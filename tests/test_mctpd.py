import pytest
import trio
import asyncdbus

from mctp_test_utils import (
    mctpd_mctp_iface_obj,
    mctpd_mctp_iface_control_obj,
    mctpd_mctp_network_obj,
    mctpd_mctp_endpoint_common_obj,
    mctpd_mctp_endpoint_control_obj,
    mctpd_mctp_endpoint_obj,
    mctpd_mctp_base_iface_obj,
)
from mctpenv import (
    Endpoint,
    MCTPSockAddr,
    MCTPControlCommand,
    MctpdWrapper,
    VDMType,
    PhysicalBinding,
)

# DBus constant symbol suffixes:
#
# - C: Connection
# - P: Path
# - I: Interface
MCTPD_C = 'au.com.codeconstruct.MCTP1'
MCTPD_MCTP_P = '/au/com/codeconstruct/mctp1'
MCTPD_MCTP_I = 'au.com.codeconstruct.MCTP.BusOwner1'
MCTPD_ENDPOINT_I = 'au.com.codeconstruct.MCTP.Endpoint1'
MCTPD_ENDPOINT_BRIDGE_I = 'au.com.codeconstruct.MCTP.Bridge1'
OPENBMC_UUID_I = 'xyz.openbmc_project.Common.UUID'
DBUS_OBJECT_MANAGER_I = 'org.freedesktop.DBus.ObjectManager'
DBUS_PROPERTIES_I = 'org.freedesktop.DBus.Properties'

MCTPD_TRECLAIM = 5


async def _introspect_path_recursive(dbus, path, node_set):
    node_set.add(path)
    dups = set()

    obj = await dbus.get_proxy_object('au.com.codeconstruct.MCTP1', path)
    iface = await obj.get_interface('org.freedesktop.DBus.Introspectable')
    data = await iface.call_introspect()
    node = asyncdbus.introspection.Node.parse(data)

    for subnode in node.nodes:
        if path == '/':
            subnode_path = '/' + subnode.name
        else:
            subnode_path = path + '/' + subnode.name

        if subnode_path in node_set:
            dups.add(subnode_path)

        d = await _introspect_path_recursive(dbus, subnode_path, node_set)
        dups.update(d)

    return dups


async def test_enumerate(dbus, mctpd):
    """Test that the dbus object tree is sensible: we can introspect all
    objects, and that there are no duplicates
    """
    dups = await _introspect_path_recursive(dbus, '/', set())
    assert not dups


async def test_setup_endpoint(dbus, mctpd):
    """Test the SetupEndpoint dbus call

    Using the default system & network ojects, call SetupEndpoint on our mock
    endpoint. We expect the dbus call to return the endpoint details, and
    the new kernel neighbour and route entries.

    We have a few things provided by the test infrastructure:

     - dbus is the dbus connection, call the mctpd_mctp_iface_obj helper to
       get the MCTP dbus interface object

     - mctpd is our wrapper for the mctpd process and mock MCTP environment.
       This has two properties that represent external state:

       mctp.system: the local system info - containing MCTP interfaces
       (mctp.system.interfaces), addresses (.addresses), neighbours
       (.neighbours) and routes (.routes). These may be updated by the running
       mctpd process during tests, over the simlated netlink socket.

       mctp.network: the set of remote MCTP endpoints connected to the system.
       Each endpoint has a physical address (.lladdr) and an EID (.eid), and a
       tiny MCTP control protocol implementation, which the mctpd process will
       interact with over simulated AF_MCTP sockets.

    By default, we get some minimal defaults for .system and .network:

     - The system has one interface ('mctp0'), assigned local EID 8. This is
       similar to a MCTP-over-i2c interface, in that physical addresses are
       a single byte.

     - The network has one endpoint (lladdr 0x1d) connected to mctp0, with no
       EID assigned. It also has a random UUID, and advertises support for MCTP
       Control Protocol and PLDM (but note that it doesn't actually implement
       any PLDM!).

    But these are only defaults; .system and .network can be altered as
    required for each test.
    """
    # shortcuts to the default system/network configuration
    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]

    # our proxy dbus object for mctpd
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    # call SetupEndpoint. This will raise an exception on any dbus error.
    (eid, net, path, new) = await mctp.call_setup_endpoint(ep.lladdr)

    # ep.eid will be updated (through the Set Endpoint ID message); this
    # should match the returned EID
    assert eid == ep.eid

    # we should have a neighbour for the new endpoint
    assert len(mctpd.system.neighbours) == 1
    neigh = mctpd.system.neighbours[0]
    assert neigh.lladdr == ep.lladdr
    assert neigh.eid == ep.eid

    # we should have a route for the new endpoint too
    assert len(mctpd.system.routes) == 1


async def test_setup_endpoint_conflict(dbus, mctpd):
    """Test that we correctly handle address conflicts on EID assignment.

    We have the following scenario:

     1. A configured peer at physaddr 1, EID A, allocated by mctpd
     2. A non-configured peer at physaddr 2, somehow carrying a default EID
        also A
     3. Attempt to enumerate physaddr 2

    At (3), we should reconfigure the EID to B.
    """
    iface = mctpd.system.interfaces[0]

    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    ep1 = mctpd.network.endpoints[0]
    (eid1, _, _, _) = await mctp.call_setup_endpoint(ep1.lladdr)

    # endpoint configured with eid1 already
    ep2 = Endpoint(iface, bytes([0x1E]), eid=eid1)
    mctpd.network.add_endpoint(ep2)

    (eid2, _, _, _) = await mctp.call_setup_endpoint(ep2.lladdr)
    assert eid1 != eid2


class CommandUnimplementedEndpoint(Endpoint):
    """An endpoint where one command (specified via opcode) reports as
    unimplemented.
    """

    def __init__(self, opcode, *args, **kwargs):
        self.unimplemented_opcode = opcode
        super().__init__(*args, **kwargs)

    async def handle_mctp_control(self, sock, src_addr, msg):
        flags, opcode = msg[0:2]
        if opcode != self.unimplemented_opcode:
            return await super().handle_mctp_control(sock, src_addr, msg)
        # report not implemented
        data = bytes([flags & 0x1F, opcode, 0x05])
        dst_addr = MCTPSockAddr.for_ep_resp(self, src_addr, sock.addr_ext)
        await sock.send(dst_addr, data)


async def test_setup_endpoint_no_get_msg_types(dbus, mctpd):
    """Test that endpoint enumeration fails if the endpoint does not
    support the (mandatory) Get Message Type Support command.
    """
    iface = mctpd.system.interfaces[0]
    ep = CommandUnimplementedEndpoint(0x05, iface, bytes([0x1E]))
    mctpd.network.add_endpoint(ep)
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    with pytest.raises(asyncdbus.errors.DBusError):
        await mctp.call_setup_endpoint(ep.lladdr)


async def test_setup_endpoint_no_get_vdm_types(dbus, mctpd):
    """Test that we can enumerate an endpoint where the (optional)
    Get Vendor Defined Message Support command is not implemented
    """
    iface = mctpd.system.interfaces[0]
    ep = CommandUnimplementedEndpoint(0x06, iface, bytes([0x1E]))
    mctpd.network.add_endpoint(ep)
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    (eid, net, path, new) = await mctp.call_setup_endpoint(ep.lladdr)
    assert eid == ep.eid


async def test_setup_endpoint_no_get_uuid(dbus, mctpd):
    """Test that we can enumerate an endpoint where the (optional)
    Get Endpoint UUID command is not implemented
    """

    iface = mctpd.system.interfaces[0]
    ep = CommandUnimplementedEndpoint(0x03, iface, bytes([0x1E]))
    mctpd.network.add_endpoint(ep)
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    (eid, net, path, new) = await mctp.call_setup_endpoint(ep.lladdr)
    assert eid == ep.eid


async def test_setup_endpoint_mtu(dbus, mctpd):
    """Newly-added endpoints should start with a minimum MTU"""
    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]

    # ensure we can distinguish a correct min mtu from a no-mtu case
    assert iface.min_mtu != 0

    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    (eid, net, path, new) = await mctp.call_setup_endpoint(ep.lladdr)

    assert len(mctpd.system.routes) == 1
    route = mctpd.system.routes[0]
    assert route.mtu == iface.min_mtu


async def test_remove_endpoint(dbus, mctpd):
    """Test neighbour removal"""
    iface = mctpd.system.interfaces[0]
    ep1 = mctpd.network.endpoints[0]

    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    (_, _, path, _) = await mctp.call_setup_endpoint(ep1.lladdr)

    assert len(mctpd.system.neighbours) == 1

    ep = await mctpd_mctp_endpoint_control_obj(dbus, path)

    await ep.call_remove()
    assert len(mctpd.system.neighbours) == 0


async def test_recover_endpoint_present(dbus, mctpd):
    iface = mctpd.system.interfaces[0]
    dev = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    (eid, net, path, new) = await mctp.call_setup_endpoint(dev.lladdr)

    ep = await dbus.get_proxy_object(MCTPD_C, path)
    ep_props = await ep.get_interface(DBUS_PROPERTIES_I)

    recovered = trio.Semaphore(initial_value=0)

    def ep_connectivity_changed(iface, changed, invalidated):
        if iface == MCTPD_ENDPOINT_I and 'Connectivity' in changed:
            if 'Available' == changed['Connectivity'].value:
                recovered.release()

    await ep_props.on_properties_changed(ep_connectivity_changed)

    ep_ep = await ep.get_interface(MCTPD_ENDPOINT_I)
    await ep_ep.call_recover()

    with trio.move_on_after(2 * MCTPD_TRECLAIM) as expected:
        await recovered.acquire()

    # Cancellation implies failure to acquire recovered, which implies failure
    # to transition 'Connectivity' to 'Available', which is a test failure.
    assert not expected.cancelled_caught


async def test_recover_endpoint_removed(dbus, mctpd, autojump_clock):
    iface = mctpd.system.interfaces[0]
    dev = mctpd.network.endpoints[0]
    mctp = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_iface = await mctpd_mctp_iface_obj(dbus, iface)
    (eid, net, path, new) = await mctp_iface.call_setup_endpoint(dev.lladdr)

    ep = await dbus.get_proxy_object(MCTPD_C, path)
    ep_props = await ep.get_interface(DBUS_PROPERTIES_I)

    degraded = trio.Semaphore(initial_value=0)

    def ep_connectivity_changed(iface, changed, invalidated):
        if iface == MCTPD_ENDPOINT_I and 'Connectivity' in changed:
            if 'Degraded' == changed['Connectivity'].value:
                degraded.release()

    await ep_props.on_properties_changed(ep_connectivity_changed)

    mctp_objmgr = await mctp.get_interface(DBUS_OBJECT_MANAGER_I)

    removed = trio.Semaphore(initial_value=0)

    def ep_removed(ep_path, interfaces):
        if ep_path == path and MCTPD_ENDPOINT_I in interfaces:
            removed.release()

    await mctp_objmgr.on_interfaces_removed(ep_removed)

    del mctpd.network.endpoints[0]
    ep_ep = await ep.get_interface(MCTPD_ENDPOINT_I)
    await ep_ep.call_recover()

    with trio.move_on_after(2 * MCTPD_TRECLAIM) as expected:
        await removed.acquire()
        await degraded.acquire()

    assert not expected.cancelled_caught


async def test_recover_endpoint_reset(dbus, mctpd, autojump_clock):
    iface = mctpd.system.interfaces[0]
    dev = mctpd.network.endpoints[0]
    mctp_iface = await mctpd_mctp_iface_obj(dbus, iface)
    (eid, net, path, new) = await mctp_iface.call_setup_endpoint(dev.lladdr)

    ep = await dbus.get_proxy_object(MCTPD_C, path)
    ep_props = await ep.get_interface(DBUS_PROPERTIES_I)

    recovered = trio.Semaphore(initial_value=0)

    def ep_connectivity_changed(iface, changed, invalidated):
        if iface == MCTPD_ENDPOINT_I and 'Connectivity' in changed:
            if 'Available' == changed['Connectivity'].value:
                recovered.release()

    await ep_props.on_properties_changed(ep_connectivity_changed)

    # Disable the endpoint device
    del mctpd.network.endpoints[0]

    ep_ep = await ep.get_interface(MCTPD_ENDPOINT_I)
    await ep_ep.call_recover()

    # Force the first poll to fail
    await trio.sleep(1)

    # Reset the endpoint device and re-enable it
    dev.reset()
    mctpd.network.add_endpoint(dev)

    with trio.move_on_after(2 * MCTPD_TRECLAIM) as expected:
        await recovered.acquire()

    assert not expected.cancelled_caught


async def test_recover_endpoint_exchange(dbus, mctpd, autojump_clock):
    iface = mctpd.system.interfaces[0]
    dev = mctpd.network.endpoints[0]
    mctp = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_iface = await mctpd_mctp_iface_obj(dbus, iface)
    (eid, net, path, new) = await mctp_iface.call_setup_endpoint(dev.lladdr)

    ep = await dbus.get_proxy_object(MCTPD_C, path)
    ep_props = await ep.get_interface(DBUS_PROPERTIES_I)

    degraded = trio.Semaphore(initial_value=0)

    def ep_connectivity_changed(iface, changed, invalidated):
        if iface == MCTPD_ENDPOINT_I and 'Connectivity' in changed:
            if 'Degraded' == changed['Connectivity'].value:
                degraded.release()

    await ep_props.on_properties_changed(ep_connectivity_changed)

    mctp_objmgr = await mctp.get_interface(DBUS_OBJECT_MANAGER_I)

    removed = trio.Semaphore(initial_value=0)

    def ep_removed(ep_path, interfaces):
        if ep_path == path and MCTPD_ENDPOINT_I in interfaces:
            removed.release()

    await mctp_objmgr.on_interfaces_removed(ep_removed)

    added = trio.Semaphore(initial_value=0)

    def ep_added(ep_path, content):
        if MCTPD_ENDPOINT_I in content:
            added.release()

    await mctp_objmgr.on_interfaces_added(ep_added)

    # Remove the current device
    del mctpd.network.endpoints[0]

    ep_ep = await ep.get_interface(MCTPD_ENDPOINT_I)
    await ep_ep.call_recover()

    # Force the first poll to fail
    await trio.sleep(1)

    # Add a new the endpoint device at the same physical address (different UUID)
    mctpd.network.add_endpoint(Endpoint(dev.iface, dev.lladdr, types=dev.types))

    with trio.move_on_after(2 * MCTPD_TRECLAIM) as expected:
        await added.acquire()
        await removed.acquire()
        await degraded.acquire()

    assert not expected.cancelled_caught


async def test_assign_endpoint_static(dbus, mctpd):
    """Test that we get the correct EID allocated (and the usual route/neigh
    setup) on an AssignEndpointStatic call
    """
    iface = mctpd.system.interfaces[0]
    dev = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    static_eid = 12

    (eid, _, _, new) = await mctp.call_assign_endpoint_static(
        dev.lladdr, static_eid
    )

    assert eid == static_eid
    assert new

    assert len(mctpd.system.neighbours) == 1
    neigh = mctpd.system.neighbours[0]
    assert neigh.lladdr == dev.lladdr
    assert neigh.eid == static_eid
    assert len(mctpd.system.routes) == 1


async def test_assign_endpoint_static_allocated(dbus, mctpd):
    """Test that we can repeat an AssignEndpointStatic call with the same
    static EID
    """
    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    dev = mctpd.network.endpoints[0]
    static_eid = 12

    (eid, _, _, new) = await mctp.call_assign_endpoint_static(
        dev.lladdr,
        static_eid,
    )

    assert eid == static_eid
    assert new

    # repeat, same EID
    (eid, _, _, new) = await mctp.call_assign_endpoint_static(
        dev.lladdr,
        static_eid,
    )

    assert eid == static_eid
    assert not new


async def test_assign_endpoint_static_conflict(dbus, mctpd):
    """Test that we cannot assign a conflicting static EID"""
    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    dev1 = mctpd.network.endpoints[0]

    dev2 = Endpoint(iface, bytes([0x1E]))
    mctpd.network.add_endpoint(dev2)

    # dynamic EID assigment for dev1
    (eid, _, _, new) = await mctp.call_assign_endpoint(
        dev1.lladdr,
    )

    assert new

    # try to assign dev2 with the dev1's existing EID
    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctp.call_assign_endpoint_static(dev2.lladdr, eid)

    assert str(ex.value) == "Address in use"


async def test_assign_endpoint_static_varies(dbus, mctpd):
    """Test that we cannot re-assign a static EID to an endpoint that already
    has a different EID allocated
    """
    iface = mctpd.system.interfaces[0]
    dev = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    static_eid = 12

    (eid, _, _, new) = await mctp.call_assign_endpoint_static(
        dev.lladdr, static_eid
    )

    assert eid == static_eid
    assert new

    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctp.call_assign_endpoint_static(dev.lladdr, 13)

    assert str(ex.value) == "Already assigned a different EID"


async def test_assign_bridge_static(dbus, mctpd):
    """Test that AssignBridgeStatic assigns the requested EID and pool to a
    bridge endpoint, and marks it as new on first call.
    """
    iface = mctpd.system.interfaces[0]
    dev = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    static_eid = 12
    pool_size = 3
    pool_start = static_eid + 1

    for _ in range(pool_size):
        dev.add_bridged_ep(Endpoint(iface, bytes()))

    (eid, pool_start_out, _, _, new) = await mctp.call_assign_bridge_static(
        dev.lladdr, static_eid, pool_start, pool_size
    )

    assert eid == static_eid
    assert pool_start_out == pool_start
    assert new


async def test_assign_bridge_static_zero_start(dbus, mctpd):
    """Test that AssignBridgeStatic sets pool start EID to bridge-eid+1
    when pool_start is passed as zero.
    """
    iface = mctpd.system.interfaces[0]
    dev = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    static_eid = 12
    pool_size = 3
    pool_start = 0
    expected_pool_start = static_eid + 1

    for _ in range(pool_size):
        dev.add_bridged_ep(Endpoint(iface, bytes()))

    (eid, pool_start_out, _, _, new) = await mctp.call_assign_bridge_static(
        dev.lladdr, static_eid, pool_start, pool_size
    )

    assert eid == static_eid
    assert pool_start_out == expected_pool_start
    assert new


async def test_assign_bridge_static_conflict(dbus, mctpd):
    """Test that AssignBridgeStatic rejects an EID that is already in use by
    a different endpoint.
    """
    iface = mctpd.system.interfaces[0]
    dev1 = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    dev2 = Endpoint(iface, bytes([0x1E]))
    mctpd.network.add_endpoint(dev2)

    static_eid = 12
    pool_size = 3
    pool_start = static_eid + 1

    for _ in range(pool_size):
        dev2.add_bridged_ep(Endpoint(iface, bytes()))

    (eid, _, _, new) = await mctp.call_assign_endpoint_static(
        dev1.lladdr, static_eid
    )
    assert eid == static_eid
    assert new

    # try to assign dev2 the same EID — must fail
    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctp.call_assign_bridge_static(
            dev2.lladdr, static_eid, pool_start, pool_size
        )

    assert str(ex.value) == "Address in use"


async def test_assign_bridge_static_pool_conflict(dbus, mctpd):
    """Test that AssignBridgeStatic rejects assigning a pool range that
    conflicts with an existing endpoint's EID, even if the bridge EID itself
    does not conflict.
    """
    iface = mctpd.system.interfaces[0]
    dev1 = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    dev2 = Endpoint(iface, bytes([0x1E]))
    mctpd.network.add_endpoint(dev2)

    # dev1 is a single endpoint assigned EID 13
    dev1_eid = 13
    (eid1, _, _, new1) = await mctp.call_assign_endpoint_static(
        dev1.lladdr, dev1_eid
    )
    assert eid1 == dev1_eid
    assert new1

    # dev2 is a bridge endpoint with EID 11, pool size 3 (pool start 12, range 12-14)
    dev2_eid = 11
    pool_size = 3
    pool_start = dev2_eid + 1

    for _ in range(pool_size):
        dev2.add_bridged_ep(Endpoint(iface, bytes()))

    # try to assign dev2 — must fail due to pool conflict at EID 13
    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctp.call_assign_bridge_static(
            dev2.lladdr, dev2_eid, pool_start, pool_size
        )

    assert str(ex.value) == "Ran out of EIDs"


async def test_get_endpoint_id(dbus, mctpd, routed_ep):
    """Test that the mctpd control protocol responder support has support for a
    basic Get Endpoint ID command
    """
    ep = routed_ep

    cmd = MCTPControlCommand(True, 0, 0x02)
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)

    # command code
    assert rsp[1] == 0x02
    # completion code indicates success
    assert rsp[2] == 0x00
    # EID matches the system
    assert rsp[3] == mctpd.system.addresses[0].eid


async def test_response_iid(mctpd):
    """Test that instance ID is populated correctly on control protocol
    responses
    """
    peer = mctpd.network.endpoints[0]
    for iid in [0, 1, 30, 31]:
        cmd = MCTPControlCommand(True, iid, 0x02)
        rsp = await peer.send_control(mctpd.network.mctp_socket, cmd)
        assert rsp[0] == iid


async def test_learn_endpoint_invalid_response_command(dbus, mctpd):
    """During a LearnEndpoint's Get Endpoint ID exchange, return a response
    from a different command; in this case Get Message Type Support, which
    happens to be the same length as a the expected Get Endpoint ID response.
    """

    class BusyEndpoint(Endpoint):
        async def handle_mctp_control(self, sock, src_addr, msg):
            flags, opcode = msg[0:2]
            if opcode != 2:
                return await super().handle_mctp_control(sock, src_addr, msg)
            dst_addr = MCTPSockAddr.for_ep_resp(self, src_addr, sock.addr_ext)
            msg = bytes([flags & 0x1F, 0x05, 0x00, 0x02, 0x00, 0x01])
            await sock.send(dst_addr, msg)

    iface = mctpd.system.interfaces[0]
    ep = BusyEndpoint(iface, bytes([0x1E]), eid=15)
    mctpd.network.add_endpoint(ep)
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctp.call_learn_endpoint(ep.lladdr)

    assert str(ex.value) == "Request failed"


async def test_setup_endpoint_invalid_set_eid_response(dbus, mctpd):
    """During a SetupEndpoint's Set Endpoint ID exchange, return a response
    that indicates that the EID has been set, but report an invalid (0) EID in
    the response.
    """

    class InvalidEndpoint(Endpoint):
        async def handle_mctp_control(self, sock, src_addr, msg):
            flags, opcode = msg[0:2]
            if opcode != 1:
                return await super().handle_mctp_control(sock, src_addr, msg)
            dst_addr = MCTPSockAddr.for_ep_resp(self, src_addr, sock.addr_ext)
            self.eid = msg[3]
            msg = bytes(
                [
                    flags & 0x1F,  # Rsp
                    0x01,  # opcode: Set Endpoint ID
                    0x00,  # cc: success
                    0x00,  # assignment accepted, no pool
                    0x00,  # set EID: invalid
                    0x00,  # pool size: 0
                ]
            )
            await sock.send(dst_addr, msg)

    iface = mctpd.system.interfaces[0]
    ep = InvalidEndpoint(iface, bytes([0x1E]), eid=0)
    mctpd.network.add_endpoint(ep)
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctp.call_setup_endpoint(ep.lladdr)

    assert str(ex.value) == "Endpoint returned failure to Set Endpoint ID"


async def test_setup_endpoint_vary_set_eid_response(dbus, mctpd):
    """During a SetupEndpoint's Set Endpoint ID exchange, return a response
    that indicates that the EID has been set, but report a different set EID in
    the response.
    """

    class VaryEndpoint(Endpoint):
        async def handle_mctp_control(self, sock, src_addr, msg):
            flags, opcode = msg[0:2]
            if opcode != 1:
                return await super().handle_mctp_control(sock, src_addr, msg)
            dst_addr = MCTPSockAddr.for_ep_resp(self, src_addr, sock.addr_ext)
            self.eid = msg[3] + 1
            msg = bytes(
                [
                    flags & 0x1F,  # Rsp
                    0x01,  # opcode: Set Endpoint ID
                    0x00,  # cc: success
                    0x00,  # assignment accepted, no pool
                    self.eid,  # set EID: valid, but not what was assigned
                    0x00,  # pool size: 0
                ]
            )
            await sock.send(dst_addr, msg)

    iface = mctpd.system.interfaces[0]
    ep = VaryEndpoint(iface, bytes([0x1E]))
    mctpd.network.add_endpoint(ep)
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    (eid, _, _, _) = await mctp.call_setup_endpoint(ep.lladdr)

    assert eid == ep.eid


async def test_assign_endpoint_vary_set_eid_uuid(dbus, mctpd):
    """An endpoint that holds its current EID and reports it in the Set
    Endpoint ID response takes the EID-change path, where the UUID query only
    completes after the object would first be published; the endpoint object
    must still expose the UUID interface, same as a plain enrollment.
    """

    class VaryEndpoint(Endpoint):
        async def handle_mctp_control(self, sock, src_addr, msg):
            flags, opcode = msg[0:2]
            if opcode != 1:
                return await super().handle_mctp_control(sock, src_addr, msg)
            dst_addr = MCTPSockAddr.for_ep_resp(self, src_addr, sock.addr_ext)
            self.eid = msg[3] + 1
            msg = bytes(
                [
                    flags & 0x1F,  # Rsp
                    0x01,  # opcode: Set Endpoint ID
                    0x00,  # cc: success
                    0x00,  # assignment accepted, no pool
                    self.eid,  # set EID: valid, but not what was assigned
                    0x00,  # pool size: 0
                ]
            )
            await sock.send(dst_addr, msg)

    iface = mctpd.system.interfaces[0]
    ep = VaryEndpoint(iface, bytes([0x1E]))
    mctpd.network.add_endpoint(ep)
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    eid, _, path, _ = await mctp.call_assign_endpoint(ep.lladdr)

    assert eid == ep.eid
    uuid_i = await mctpd_mctp_endpoint_obj(
        dbus, path, "xyz.openbmc_project.Common.UUID"
    )
    assert await uuid_i.get_uuid() == str(ep.uuid)


async def test_setup_endpoint_conflicting_set_eid_response(dbus, mctpd):
    """During a SetupEndpoint's Set Endpoint ID exchange, return a response
    that indicates that the EID has been set, but report a different set EID in
    the response, which conflicts with another endpoint
    """

    class ConflictingEndpoint(Endpoint):
        def __init__(self, iface, lladdr, conflict_eid):
            super().__init__(iface, lladdr)
            self.conflict_eid = conflict_eid

        async def handle_mctp_control(self, sock, src_addr, msg):
            flags, opcode = msg[0:2]
            if opcode != 1:
                return await super().handle_mctp_control(sock, src_addr, msg)
            dst_addr = MCTPSockAddr.for_ep_resp(self, src_addr, sock.addr_ext)
            # reject reality, use a conflicting eid
            self.eid = self.conflict_eid
            msg = bytes(
                [
                    flags & 0x1F,  # Rsp
                    0x01,  # opcode: Set Endpoint ID
                    0x00,  # cc: success
                    0x00,  # assignment accepted, no pool
                    self.eid,  # set EID: valid, but not what was assigned
                    0x00,  # pool size: 0
                ]
            )
            await sock.send(dst_addr, msg)

    iface = mctpd.system.interfaces[0]
    ep1 = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    (eid1, _, _, _) = await mctp.call_setup_endpoint(ep1.lladdr)
    assert eid1 == ep1.eid

    ep2 = ConflictingEndpoint(iface, bytes([0x1F]), ep1.eid)
    mctpd.network.add_endpoint(ep2)
    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctp.call_setup_endpoint(ep2.lladdr)

    assert "already used" in str(ex.value)


async def test_learn_endpoint_invalid_response_iid(dbus, mctpd):
    """Ensure a response with an invalid IID is discarded"""

    class InvalidIIDEndpoint(Endpoint):
        async def handle_mctp_control(self, sock, src_addr, msg):
            # bump IID
            flags = msg[0]
            iid_mask = 0x1D
            flags = (flags & ~iid_mask) | ((flags + 1) & iid_mask)
            msg = bytes([flags]) + msg[1:]
            return await super().handle_mctp_control(sock, src_addr, msg)

    iface = mctpd.system.interfaces[0]
    ep = InvalidIIDEndpoint(iface, bytes([0x1E]), eid=15)
    mctpd.network.add_endpoint(ep)
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctp.call_learn_endpoint(ep.lladdr)

    assert str(ex.value) == "Request failed"


async def test_query_message_types(dbus, mctpd):
    """Ensure we're parsing Get Message Type Support responses"""
    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]
    ep_types = [0, 1, 5]
    ep.types = ep_types

    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    (eid, net, path, new) = await mctp.call_setup_endpoint(ep.lladdr)

    assert eid == ep.eid

    ep = await mctpd_mctp_endpoint_common_obj(dbus, path)

    query_types = list(await ep.get_supported_message_types())
    ep_types.sort()
    query_types.sort()

    assert ep_types == query_types


async def test_query_vdm_types(dbus, mctpd):
    """Test that VendorDefinedMessageTypes is queried and populated."""
    iface = mctpd.system.interfaces[0]
    vdm_types = [
        VDMType(VDMType.TYPE_PCI, 0x1234, 0x5678),
        VDMType(VDMType.TYPE_IANA, 0xABCDEF12, 0x3456),
    ]
    ep = Endpoint(iface, bytes([0x1E]), eid=15, vdm_msg_types=vdm_types)
    mctpd.network.add_endpoint(ep)

    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    (eid, net, path, new) = await mctp.call_learn_endpoint(ep.lladdr)

    assert eid == ep.eid

    ep_obj = await mctpd_mctp_endpoint_common_obj(dbus, path)

    r = await ep_obj.get_vendor_defined_message_types()
    ret_vdm_types = VDMType.parse_dbus(r)
    assert set(vdm_types) == set(ret_vdm_types)


async def test_query_vdm_types_no_control(dbus, mctpd):
    """Test that we query VDM types if *only* a VDM type is reported in the
    non-vendor Message Type Support response
    """
    iface = mctpd.system.interfaces[0]
    vdm_types = [
        VDMType(VDMType.TYPE_PCI, 0x1234, 0x5678),
    ]
    # only include the VDM type
    ep = Endpoint(
        iface,
        bytes([0x1E]),
        eid=15,
        types=[VDMType.TYPE_PCI],
        vdm_msg_types=vdm_types,
    )
    mctpd.network.add_endpoint(ep)

    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    (eid, net, path, new) = await mctp.call_learn_endpoint(ep.lladdr)

    assert eid == ep.eid

    ep_obj = await mctpd_mctp_endpoint_common_obj(dbus, path)

    # Query VendorDefinedMessageTypes property
    vdm_types = list(await ep_obj.get_vendor_defined_message_types())

    assert len(vdm_types) == 1


class InvalidVDMEndpointBase(Endpoint):
    async def handle_mctp_control(self, sock, addr, data):
        flags, opcode = data[0:2]
        if opcode != 0x06:
            return await super().handle_mctp_control(sock, addr, data)
        iid = flags & 0x1F
        raddr = MCTPSockAddr.for_ep_resp(self, addr, sock.addr_ext)
        hdr = [iid, opcode]
        resp = hdr + [0x00, 0xFF] + self.get_invalid_vdm_data()
        await sock.send(raddr, bytes(resp))

    def get_invalid_vdm_data(self):
        raise NotImplementedError


class InvalidPCIeLengthEndpoint(InvalidVDMEndpointBase):
    def get_invalid_vdm_data(self):
        # Format 0 (PCIe) but send 1 bytes for vendor_id (invalid)
        return [0, 0x12, 0x78, 0x90]


class InvalidIANALengthEndpoint(InvalidVDMEndpointBase):
    def get_invalid_vdm_data(self):
        # Format 1 (IANA) but send 3 bytes for vendor_id (invalid)
        return [1, 0xAB, 0xCD, 0xEF, 0x34, 0x56]


class InvalidFormatEndpoint(InvalidVDMEndpointBase):
    def get_invalid_vdm_data(self):
        # Format 2 (invalid - only 0 and 1 are valid)
        return [2, 0x12, 0x34, 0x56, 0x78]


async def _assert_vdm_types_empty(dbus, mctp, ep):
    (eid, _, path, _) = await mctp.call_learn_endpoint(ep.lladdr)
    assert eid == ep.eid
    ep_obj = await mctpd_mctp_endpoint_common_obj(dbus, path)
    vdm_types = list(await ep_obj.get_vendor_defined_message_types())
    assert len(vdm_types) == 0


async def test_query_vdm_types_invalid_pcie_length(dbus, mctpd):
    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    ep = InvalidPCIeLengthEndpoint(iface, bytes([0x1E]), eid=15)
    mctpd.network.add_endpoint(ep)
    await _assert_vdm_types_empty(dbus, mctp, ep)


async def test_query_vdm_types_invalid_iana_length(dbus, mctpd):
    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    ep = InvalidIANALengthEndpoint(iface, bytes([0x1F]), eid=16)
    mctpd.network.add_endpoint(ep)
    await _assert_vdm_types_empty(dbus, mctp, ep)


async def test_query_vdm_types_invalid_format(dbus, mctpd):
    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    ep = InvalidFormatEndpoint(iface, bytes([0x20]), eid=17)
    mctpd.network.add_endpoint(ep)
    await _assert_vdm_types_empty(dbus, mctp, ep)


async def test_query_vdm_types_unsupported(dbus, mctpd):
    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    ep = Endpoint(iface, bytes([0x21]), eid=18, vdm_msg_types=None)
    mctpd.network.add_endpoint(ep)
    await _assert_vdm_types_empty(dbus, mctp, ep)


async def test_query_vdm_types_repeating(dbus, mctpd):
    """Test that we need to be increasing the VDM set selector: otherwise
    a peer may send infinite VDM types
    """

    class RepeatingVDMEndpoint(Endpoint):
        async def handle_mctp_control(self, sock, addr, data):
            flags, opcode = data[0:2]
            if opcode != 0x06:
                return await super().handle_mctp_control(sock, addr, data)
            iid = flags & 0x1F
            raddr = MCTPSockAddr.for_ep_resp(self, addr, sock.addr_ext)
            hdr = [iid, opcode]
            # always report a next selector of 1
            resp = hdr + [0x00, 0x01, 0x00, 0xAA, 0xBB, 0xCC, 0xDD]
            await sock.send(raddr, bytes(resp))

    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    ep = RepeatingVDMEndpoint(iface, bytes([0x21]), eid=18, vdm_msg_types=None)
    mctpd.network.add_endpoint(ep)
    await _assert_vdm_types_empty(dbus, mctp, ep)


async def _wait_for_endpoint(dbus, path):
    """Wait for an endpoint object to be published, returning the
    managed objects."""
    mctp_obj = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_objmgr = await mctp_obj.get_interface(DBUS_OBJECT_MANAGER_I)
    for _ in range(50):
        objects = await mctp_objmgr.call_get_managed_objects()
        if path in objects:
            break
        await trio.sleep(0.01)
    return objects


async def test_bridge_grte_discovers_downstream(dbus, mctpd):
    """A bridge that implements Get Routing Table Entries has its
    downstream endpoints discovered directly from the routing table,
    no polling required."""
    iface = mctpd.system.interfaces[0]
    child = Endpoint(iface, bytes())
    bridge = Endpoint(iface, bytes([0x1E]), types=[0, 1])
    bridge.add_bridged_ep(child)
    mctpd.network.add_endpoint(bridge)

    expected_bridge_eid = 9
    expected_child_eid = 10
    bridge.routing_entries = [
        (1, expected_child_eid, 0x00, 0x00, 0x00, bytes())
    ]

    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    (eid, net, path, new) = await mctp.call_assign_endpoint(bridge.lladdr)
    assert new
    assert eid == expected_bridge_eid
    assert child.eid == expected_child_eid

    child_path = (
        f'/au/com/codeconstruct/mctp1/networks/{net}/endpoints/{child.eid}'
    )
    objects = await _wait_for_endpoint(dbus, child_path)
    assert child_path in objects


async def test_bridge_grte_unsupported_falls_back_to_poll(
    dbus, sysnet, nursery, autojump_clock
):
    """If a bridge does not support Get Routing Table Entries, mctpd
    falls back to polling the bridge's pool, and downstream endpoints
    are still discovered."""
    poll_interval = 2500
    config = f"""
    [bus-owner]
    endpoint_poll_ms = {poll_interval}
    """
    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    child = Endpoint(iface, bytes())
    bridge = Endpoint(iface, bytes([0x1E]), types=[0, 1])
    bridge.add_bridged_ep(child)
    mctpd.network.add_endpoint(bridge)

    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    mctp_obj = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_objmgr = await mctp_obj.get_interface(DBUS_OBJECT_MANAGER_I)
    endpoint_added = trio.Semaphore(initial_value=0)

    def ep_added(ep_path, content):
        if MCTPD_ENDPOINT_I in content:
            endpoint_added.release()

    await mctp_objmgr.on_interfaces_added(ep_added)
    (eid, net, path, new) = await mctp.call_assign_endpoint(bridge.lladdr)
    assert new

    with trio.move_on_after(poll_interval / 1000 * 2) as expected:
        await endpoint_added.acquire()

    assert not expected.cancelled_caught, (
        "Timeout waiting for downstream endpoint via poll fallback"
    )

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_bridge_cascade_invalid_nested_pool(dbus, mctpd):
    """A nested bridge that reports a pool outside the pool of the
    bridge above it is not descended into."""
    iface = mctpd.system.interfaces[0]

    leaf = Endpoint(iface, bytes())
    leaf.eid = 200

    tier1 = Endpoint(iface, bytes(), types=[0, 1])
    tier1.add_bridged_ep(leaf)
    tier1.allocated_pool = (leaf.eid, 1)
    tier1.routing_entries = [(1, leaf.eid, 0x00, 0x00, 0x00, bytes())]

    tier0 = Endpoint(iface, bytes([0x1E]), types=[0, 1])
    tier0.add_bridged_ep(tier1)
    tier0.routing_entries = [(1, 10, 0x80, 0x00, 0x00, bytes())]
    mctpd.network.add_endpoint(tier0)

    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    (eid, net, path, new) = await mctp.call_assign_endpoint(tier0.lladdr)
    assert new
    assert tier1.eid == 10

    base = f'/au/com/codeconstruct/mctp1/networks/{net}/endpoints'
    objects = await _wait_for_endpoint(dbus, f'{base}/{tier1.eid}')
    assert f'{base}/{tier1.eid}' in objects
    assert f'{base}/{leaf.eid}' not in objects


async def test_bridge_cascade_mixed_capability(
    dbus, sysnet, nursery, autojump_clock
):
    """A cascaded bridge system where the first-tier bridge doesn't
    support GRTE (so its downstream is found by polling) but the
    nested second-tier bridge behind it does: mctpd should discover
    the nested bridge via polling, learn its pool via Get Allocation
    Information (since it wasn't allocated by us), then use GRTE
    directly against it to discover its own downstream endpoint."""

    poll_interval = 2500
    config = f"""
    [bus-owner]
    endpoint_poll_ms = {poll_interval}
    """
    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]

    leaf = Endpoint(iface, bytes())
    leaf.eid = 11

    tier1 = Endpoint(iface, bytes(), types=[0, 1])
    tier1.add_bridged_ep(leaf)
    # Simulate tier1 already having received this pool from tier0
    # and it must be learned via Get Allocation Information instead.
    tier1.allocated_pool = (leaf.eid, 1)
    tier1.routing_entries = [(1, leaf.eid, 0x00, 0x00, 0x00, bytes())]

    tier0 = Endpoint(iface, bytes([0x1E]), types=[0, 1])
    tier0.add_bridged_ep(tier1)
    # tier0.routing_entries left unset: GRTE unsupported, forcing the
    # poll fallback that discovers tier1.
    mctpd.network.add_endpoint(tier0)

    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    mctp_obj = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_objmgr = await mctp_obj.get_interface(DBUS_OBJECT_MANAGER_I)
    endpoint_added = trio.Semaphore(initial_value=0)
    found = []

    def ep_added(ep_path, content):
        if MCTPD_ENDPOINT_I in content:
            found.append(ep_path)
            endpoint_added.release()

    await mctp_objmgr.on_interfaces_added(ep_added)
    (eid, net, path, new) = await mctp.call_assign_endpoint(tier0.lladdr)
    assert new

    with trio.move_on_after(poll_interval / 1000 * 2) as expected:
        for _ in range(3):
            await endpoint_added.acquire()

    assert not expected.cancelled_caught, (
        "Timeout waiting for cascaded bridge endpoints"
    )
    assert (
        f'/au/com/codeconstruct/mctp1/networks/{net}/endpoints/{tier1.eid}'
        in found
    )
    assert (
        f'/au/com/codeconstruct/mctp1/networks/{net}/endpoints/{leaf.eid}'
        in found
    )

    res = await mctpd.stop_mctpd()
    assert res == 0


async def _endpoint_paths(dbus):
    mctp_obj = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_objmgr = await mctp_obj.get_interface(DBUS_OBJECT_MANAGER_I)
    return await mctp_objmgr.call_get_managed_objects()


async def test_bridge_grte_refresh_discovers_new_endpoint(
    dbus, sysnet, nursery, autojump_clock
):
    """An endpoint that appears in a bridge's routing table after the
    bridge was set up is discovered by the periodic table refresh."""
    poll_interval = 2500
    config = f"""
    [bus-owner]
    routing_table_poll_ms = {poll_interval}
    """
    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    first = Endpoint(iface, bytes())
    late = Endpoint(iface, bytes())
    bridge = Endpoint(iface, bytes([0x1E]), types=[0, 1])
    bridge.add_bridged_ep(first)
    bridge.add_bridged_ep(late)
    bridge.routing_entries = [(1, 10, 0x00, 0x00, 0x00, bytes())]
    mctpd.network.add_endpoint(bridge)

    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    (eid, net, path, new) = await mctp.call_assign_endpoint(bridge.lladdr)
    assert new
    assert (first.eid, late.eid) == (10, 11)

    base = f'/au/com/codeconstruct/mctp1/networks/{net}/endpoints'
    objects = await _wait_for_endpoint(dbus, f'{base}/{first.eid}')
    assert f'{base}/{first.eid}' in objects
    assert f'{base}/{late.eid}' not in objects

    # no table change, no discovery
    await trio.sleep(poll_interval / 1000 * 1.5)
    objects = await _endpoint_paths(dbus)
    assert f'{base}/{late.eid}' not in objects

    bridge.routing_entries.append((1, 11, 0x00, 0x00, 0x00, bytes()))
    await trio.sleep(poll_interval / 1000 * 1.5)
    objects = await _endpoint_paths(dbus)
    assert f'{base}/{late.eid}' in objects

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_bridge_cascade_grte_refresh_nested(
    dbus, sysnet, nursery, autojump_clock
):
    """An endpoint that appears behind a nested bridge only shows up in
    the nested bridge's routing table. The refresh of the top-level
    bridge walks down to the nested bridge and discovers it."""
    poll_interval = 2500
    config = f"""
    [bus-owner]
    routing_table_poll_ms = {poll_interval}
    """
    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    first = Endpoint(iface, bytes())
    first.eid = 11
    late = Endpoint(iface, bytes())
    late.eid = 12

    tier1 = Endpoint(iface, bytes(), types=[0, 1])
    tier1.add_bridged_ep(first)
    tier1.add_bridged_ep(late)
    tier1.allocated_pool = (first.eid, 2)
    tier1.routing_entries = [(1, first.eid, 0x00, 0x00, 0x00, bytes())]

    tier0 = Endpoint(iface, bytes([0x1E]), types=[0, 1])
    tier0.add_bridged_ep(tier1)
    tier0.routing_entries = [(1, 10, 0x80, 0x00, 0x00, bytes())]
    mctpd.network.add_endpoint(tier0)

    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    (eid, net, path, new) = await mctp.call_assign_endpoint(tier0.lladdr)
    assert new
    assert tier1.eid == 10

    base = f'/au/com/codeconstruct/mctp1/networks/{net}/endpoints'
    objects = await _wait_for_endpoint(dbus, f'{base}/{first.eid}')
    assert f'{base}/{tier1.eid}' in objects
    assert f'{base}/{first.eid}' in objects
    assert f'{base}/{late.eid}' not in objects

    # tier0's table is unchanged; only tier1's gains the entry
    tier1.routing_entries.append((1, late.eid, 0x00, 0x00, 0x00, bytes()))
    await trio.sleep(poll_interval / 1000 * 1.5)
    objects = await _endpoint_paths(dbus)
    assert f'{base}/{late.eid}' in objects

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_network_local_eids_single(dbus, mctpd):
    """Network1.LocalEIDs should reflect locally-assigned EID state"""
    iface = mctpd.system.interfaces[0]

    net = await mctpd_mctp_network_obj(dbus, iface.net)
    eids = list(await net.get_local_eids())

    assert eids == [8]


async def test_network_local_eids_multiple(dbus, mctpd):
    iface = mctpd.system.interfaces[0]
    await mctpd.system.add_address(mctpd.system.Address(iface, 9))

    net = await mctpd_mctp_network_obj(dbus, iface.net)
    eids = list(await net.get_local_eids())

    assert eids == [8, 9]


async def test_network_local_eids_none(dbus, mctpd):
    iface = mctpd.system.interfaces[0]
    await mctpd.system.del_address(mctpd.system.Address(iface, 8))

    net = await mctpd_mctp_network_obj(dbus, iface.net)
    eids = list(await net.get_local_eids())

    assert eids == []


async def test_concurrent_recovery_setup(dbus, mctpd, autojump_clock):
    iface = mctpd.system.interfaces[0]
    mctp_i = await mctpd_mctp_iface_obj(dbus, iface)

    # mctpd context tracks 20 peer objects by default, add and set up 19 so we
    # reach the allocation boundary.
    split = 19
    for i in range(split):
        pep = Endpoint(iface, bytes([0x1E + i]))
        mctpd.network.add_endpoint(pep)
        (_, _, path, _) = await mctp_i.call_setup_endpoint(pep.lladdr)

    # Grab the DBus path for an endpoint that we will cause to be removed from
    # the network through the recovery path. Arbitrarily use the most recent
    # one added
    ep = await dbus.get_proxy_object(MCTPD_C, path)
    ep_props = await ep.get_interface(DBUS_PROPERTIES_I)

    # Set up a match for Connectivity transitioning to Degraded on the endpoint
    # for which we request recovery
    degraded = trio.Semaphore(initial_value=0)

    def ep_connectivity_changed(iface, changed, invalidated):
        if iface == MCTPD_ENDPOINT_I and 'Connectivity' in changed:
            if 'Degraded' == changed['Connectivity'].value:
                degraded.release()

    await ep_props.on_properties_changed(ep_connectivity_changed)

    # Set up a match for the recovery endpoint object being removed from DBus
    mctp_p = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_objmgr = await mctp_p.get_interface(DBUS_OBJECT_MANAGER_I)
    removed = trio.Semaphore(initial_value=0)

    def ep_removed(ep_path, interfaces):
        if ep_path == path and MCTPD_ENDPOINT_I in interfaces:
            removed.release()

    await mctp_objmgr.on_interfaces_removed(ep_removed)

    # Delete the endpoint from the network so its recovery will fail after
    # timeout. Note we delete at the split index as the network was already
    # populated with the default endpoint
    del mctpd.network.endpoints[split]

    # Begin recovery for the endpoint ...
    ep_ep = await ep.get_interface(MCTPD_ENDPOINT_I)
    await ep_ep.call_recover()

    # ... and wait until we're notified the recovery process has begun
    with trio.move_on_after(1) as expected:
        await degraded.acquire()
    assert not expected.cancelled_caught

    # Now that we're asynchronously waiting for the endpoint recovery process
    # to complete, force a realloc() of the peer object array by adding a new
    # peer, which will invalidate the recovering peer's pointer
    pep = Endpoint(iface, bytes([0x1E + split]))
    mctpd.network.add_endpoint(pep)
    (_, _, _, new) = await mctp_i.call_setup_endpoint(pep.lladdr)
    assert new

    # Verify the recovery process completed gracefully with removal of the
    # endpoint's DBus object
    with trio.move_on_after(2 * MCTPD_TRECLAIM) as expected:
        await removed.acquire()
    assert not expected.cancelled_caught


async def test_bridged_learn_endpoint(dbus, mctpd):
    """Bridged EP can be discovered via Network1.LearnEndpoint"""
    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]
    br_ep = Endpoint(iface, bytes(), eid=10, types=[0, 2])
    ep.add_bridged_ep(br_ep)
    mctpd.network.add_endpoint(br_ep)

    await mctpd.system.add_route(mctpd.system.Route(br_ep.eid, 1, iface=iface))
    # static neighbour; no gateway route support at present
    await mctpd.system.add_neighbour(
        mctpd.system.Neighbour(iface, ep.lladdr, br_ep.eid)
    )

    net = await mctpd_mctp_network_obj(dbus, iface.net)
    (path, new) = await net.call_learn_endpoint(br_ep.eid)

    assert (
        path == f'/au/com/codeconstruct/mctp1/networks/1/endpoints/{br_ep.eid}'
    )
    assert new


async def test_network_learn_endpoint_absent(dbus, mctpd):
    iface = mctpd.system.interfaces[0]

    net = await mctpd_mctp_network_obj(dbus, iface.net)

    with pytest.raises(asyncdbus.errors.DBusError):
        await net.call_learn_endpoint(10)


async def test_change_network(dbus, mctpd):
    """Change a network id, while we have an active endpoint on that net"""
    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]

    net = await mctpd_mctp_network_obj(dbus, 1)
    assert net is not None

    iface.net = 2
    await mctpd.system.notify_interface(iface)

    # we should now have a new net at 2
    net = await mctpd_mctp_network_obj(dbus, 2)
    assert net is not None

    # and nothing at 1
    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctpd_mctp_network_obj(dbus, 1)
    assert (
        str(ex.value)
        == "Unknown object '/au/com/codeconstruct/mctp1/networks/1'."
    )

    # endpoint should be present under 2/
    ep = await mctpd_mctp_endpoint_common_obj(
        dbus, '/au/com/codeconstruct/mctp1/networks/2/endpoints/8'
    )
    assert ep is not None


async def test_del_interface_last(dbus, mctpd):
    """Delete our only interface"""
    iface = mctpd.system.interfaces[0]
    await mctpd.system.del_interface(iface)

    # interface should be gone
    with pytest.raises(asyncdbus.errors.DBusError):
        await mctpd_mctp_iface_obj(dbus, iface)

    # network should be gone
    with pytest.raises(asyncdbus.errors.DBusError):
        await mctpd_mctp_network_obj(dbus, iface.net)


async def test_del_interface_with_peers(dbus, mctpd):
    """Delete an interface with peers attached, ensure all are gone"""
    net = mctpd.system.interfaces[0].net
    iface = mctpd.system.Interface(
        'mctp1',
        2,
        net,
        bytes([0x10]),
        68,
        254,
        True,
    )
    await mctpd.system.add_interface(iface)

    eps = [
        Endpoint(iface, bytes([0x11])),
        Endpoint(iface, bytes([0x12])),
        Endpoint(iface, bytes([0x13])),
    ]

    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    paths = []
    for ep in eps:
        mctpd.network.add_endpoint(ep)
        (eid, _, path, _) = await mctp.call_setup_endpoint(ep.lladdr)
        assert eid == ep.eid
        paths.append(path)

    await mctpd.system.del_interface(iface)

    # interface should be gone
    with pytest.raises(asyncdbus.errors.DBusError):
        await mctpd_mctp_iface_obj(dbus, iface)

    # .. but the network should remain, as the default interface is still
    # present
    _ = await mctpd_mctp_network_obj(dbus, net)

    for path in paths:
        with pytest.raises(asyncdbus.errors.DBusError) as ex:
            ep = await mctpd_mctp_endpoint_common_obj(dbus, path)
        assert str(ex.value).startswith("Unknown object")


async def test_add_interface(dbus, mctpd):
    """Remove and re-add an interface"""
    net = 1
    # Create a new netdevice
    iface = mctpd.system.Interface('mctpnew', 10, net, bytes([]), 68, 254, True)
    await mctpd.system.add_interface(iface)
    await mctpd.system.add_address(mctpd.system.Address(iface, 88))
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    # Add an endpoint on the interface
    mctpd.network.add_endpoint(Endpoint(iface, bytes([]), types=[0, 1]))

    static_eid = 30
    (eid, _, _, new) = await mctp.call_assign_endpoint_static(
        bytes([]), static_eid
    )
    assert eid == static_eid
    assert new
    assert mctpd.system.lookup_route(net, static_eid).iface == iface

    # Remove the netdevice
    await mctpd.system.del_interface(iface)

    # Interface should be gone
    with pytest.raises(asyncdbus.errors.DBusError):
        await mctpd_mctp_iface_obj(dbus, iface)
    assert mctpd.system.lookup_route(net, static_eid) is None

    # Re-add the same interface name again, with a new ifindex 11
    iface = mctpd.system.Interface('mctpnew', 11, net, bytes([]), 68, 254, True)
    await mctpd.system.add_interface(iface)
    await mctpd.system.add_address(mctpd.system.Address(iface, 89))
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    # Add an endpoint on the interface
    mctpd.network.add_endpoint(Endpoint(iface, bytes([]), types=[0, 1]))

    # Old route should still be gone
    assert mctpd.system.lookup_route(net, static_eid) is None

    static_eid = 40
    (eid, _, _, new) = await mctp.call_assign_endpoint_static(
        bytes([]), static_eid
    )
    assert eid == static_eid
    assert new
    assert mctpd.system.lookup_route(net, static_eid).iface == iface


async def test_interface_rename(dbus, mctpd):
    iface = mctpd.system.interfaces[0]
    iface_obj = await mctpd_mctp_iface_obj(dbus, iface)
    assert iface_obj.path.endswith(iface.name)

    new_name = "newmctp0"
    iface.name = new_name
    await mctpd.system.notify_interface(iface)

    iface_obj = await mctpd_mctp_iface_obj(dbus, iface)
    assert iface_obj.path.endswith(new_name)


async def test_interface_rename_with_peers(dbus, mctpd):
    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]

    iface_obj = await mctpd_mctp_iface_obj(dbus, iface)
    assert iface_obj.path.endswith(iface.name)

    # access the endpoint object before rename
    (_, _, ep_path, _) = await iface_obj.call_setup_endpoint(ep.lladdr)
    ep_obj = await dbus.get_proxy_object(MCTPD_C, ep_path)

    new_name = "newmctp0"
    iface.name = new_name
    await mctpd.system.notify_interface(iface)

    iface_obj = await mctpd_mctp_iface_obj(dbus, iface)
    assert iface_obj.path.endswith(new_name)

    # ensure the endpoint persists after rename
    ep_obj = await dbus.get_proxy_object(MCTPD_C, ep_path)
    assert ep_obj is not None


async def test_config_dyn_eid_range_min(nursery, dbus, sysnet):
    """Test that we use the minimum EID from the dynamic_eid_range config"""
    (min_dyn_eid, max_dyn_eid) = (20, 254)
    config = f"""
    [bus-owner]
    dynamic_eid_range = [{min_dyn_eid}, {max_dyn_eid}]
    """

    # since we're specifying per-test config, we create the wrapper directly
    # rather than using the fixture.
    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]

    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    (eid, net, path, new) = await mctp.call_setup_endpoint(ep.lladdr)
    assert eid == min_dyn_eid
    assert ep.eid == eid

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_config_dyn_eid_range_max(nursery, dbus, sysnet):
    """Test that we use the maximum EID from the dynamic_eid_range config"""
    (min_dyn_eid, max_dyn_eid) = (20, 21)
    config = f"""
    [bus-owner]
    dynamic_eid_range = [{min_dyn_eid}, {max_dyn_eid}]
    """

    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    mctpd.network.add_endpoint(Endpoint(iface, bytes([0x01]), types=[0, 1]))
    mctpd.network.add_endpoint(Endpoint(iface, bytes([0x02]), types=[0, 1]))

    for i in range(0, 2):
        ep = mctpd.network.endpoints[i]
        (eid, net, path, new) = await mctp.call_setup_endpoint(ep.lladdr)
        assert eid >= 20 and eid <= 21

    # we should have run out of EIDs
    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        ep = mctpd.network.endpoints[2]
        (eid, net, path, new) = await mctp.call_setup_endpoint(ep.lladdr)

    assert str(ex.value) == "Ran out of EIDs"
    assert mctpd.network.endpoints[2].eid == 0

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_assign_dynamic_bridge_eid(dbus, mctpd):
    """Test bridge endpoint dynamic EID assignment and downstream
    endpoint EID allocation

    Tests that:
    - Bridge endpoint can be assigned a dynamic EID
    - Downstream endpoints get contiguous EIDs after bridge's own eid
    """
    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    ep = mctpd.network.endpoints[0]
    pool_size = 2

    # Set up bridged endpoints as undiscovered EID 0
    for i in range(pool_size):
        br_ep = Endpoint(iface, bytes(), types=[0])
        ep.add_bridged_ep(br_ep)
        mctpd.network.add_endpoint(br_ep)

    # dynamic EID assigment for dev1
    (eid, _, path, new) = await mctp.call_assign_endpoint(ep.lladdr)

    assert new
    assert ep.allocated_pool == (eid + 1, pool_size)


async def test_bridge_ep_conflict_static(dbus, mctpd):
    """Test that static allocations are not permitted, if they would conflict
    with a bridge pool
    """
    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    ep = mctpd.network.endpoints[0]
    n_bridged = 3

    # add downstream devices
    for i in range(n_bridged):
        br_ep = Endpoint(iface, bytes())
        ep.add_bridged_ep(br_ep)

    (eid, _, path, new) = await mctp.call_assign_endpoint(ep.lladdr)
    assert ep.allocated_pool == (eid + 1, n_bridged)

    # ensure no static assignment can be made from the bridged range
    for i in range(n_bridged):
        dev = Endpoint(iface, bytes([0x30 + i]))
        mctpd.network.add_endpoint(dev)
        with pytest.raises(asyncdbus.errors.DBusError):
            await mctp.call_assign_endpoint_static(dev.lladdr, ep.eid + 1 + i)

    # ... but we're okay with the EID following
    dev = Endpoint(iface, bytes([0x30 + n_bridged]))
    mctpd.network.add_endpoint(dev)
    static_eid = ep.eid + 1 + n_bridged
    (eid, _, _, _) = await mctp.call_assign_endpoint_static(
        dev.lladdr, static_eid
    )

    assert eid == static_eid


async def test_bridge_ep_conflict_learn(dbus, mctpd):
    """Test that learnt allocations (ie, pre-assigned device EIDs) are not
    permitted, if they would conflict with a bridge pool
    """
    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    ep = mctpd.network.endpoints[0]
    n_bridged = 3

    # add downstream devices
    for i in range(n_bridged):
        br_ep = Endpoint(iface, bytes())
        ep.add_bridged_ep(br_ep)

    (eid, _, path, new) = await mctp.call_assign_endpoint(ep.lladdr)
    assert ep.allocated_pool == (eid + 1, n_bridged)

    # ensure no learnt assignment can be made from the bridged range
    for i in range(n_bridged):
        dev = Endpoint(iface, bytes([0x30 + i]), eid=ep.eid + 1 + i)
        mctpd.network.add_endpoint(dev)
        with pytest.raises(asyncdbus.errors.DBusError):
            await mctp.call_learn_endpoint(dev.lladdr)

    # ... but we're okay with the EID following
    dev_eid = ep.eid + 1 + n_bridged
    dev = Endpoint(iface, bytes([0x30 + n_bridged]), eid=dev_eid)
    mctpd.network.add_endpoint(dev)
    (eid, _, _, _) = await mctp.call_learn_endpoint(dev.lladdr)

    assert eid == dev_eid


async def test_bridge_ep_conflict_setup(dbus, mctpd):
    """Test that learnt allocations (ie, pre-assigned device EIDs) are not
    permitted through SetupEndpoint, if they would conflict with a bridge pool
    """
    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    ep = mctpd.network.endpoints[0]
    n_bridged = 3

    # add downstream devices
    for i in range(n_bridged):
        br_ep = Endpoint(iface, bytes())
        ep.add_bridged_ep(br_ep)

    (eid, _, path, new) = await mctp.call_assign_endpoint(ep.lladdr)
    assert ep.allocated_pool == (eid + 1, n_bridged)
    pool_range = range(ep.allocated_pool[0], ep.allocated_pool[1] + 1)

    # ensure no SetupEndpoint assignment can be made from the bridged range;
    # these should get reassigned elsewhere.
    for i in range(n_bridged):
        dev = Endpoint(iface, bytes([0x30 + i]), eid=ep.eid + 1 + i)
        mctpd.network.add_endpoint(dev)
        (eid, _, _, _) = await mctp.call_setup_endpoint(dev.lladdr)
        assert eid not in pool_range


async def test_bridge_setup_reassign(dbus, mctpd):
    """Test that mctpd will reassign a bridge endpoints (pre-configured) EID if
    necessary to satisfy the bridge pool allocation
    """
    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    # ep: regular endpoint, will conflict with a bridge pool
    ep = mctpd.network.endpoints[0]
    static_eid = 10
    (eid, _, _, _) = await mctp.call_assign_endpoint_static(
        ep.lladdr, static_eid
    )

    assert eid == static_eid

    # br: our bridge
    conflict_eid = 9
    br = Endpoint(iface, bytes([ep.lladdr[0] + 1]), eid=conflict_eid)
    br.add_bridged_ep(Endpoint(iface, bytes()))
    mctpd.network.add_endpoint(br)

    (eid, _, _, _) = await mctp.call_setup_endpoint(br.lladdr)
    assert eid != conflict_eid
    assert br.allocated_pool is not None
    assert br.allocated_pool[0] == eid + 1


async def test_assign_dynamic_eid_limited_pool(nursery, dbus, sysnet):
    """Test that we truncate the requested pool size to the max_pool_size
    config
    """
    max_pool_size = 1
    config = f"""
    [bus-owner]
    max_pool_size = {max_pool_size}
    """

    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    # Set up bridged endpoints as undiscovered EID 0
    for i in range(0, 2):
        br_ep = Endpoint(iface, bytes(), types=[0, 2])
        ep.add_bridged_ep(br_ep)
        mctpd.network.add_endpoint(br_ep)

    # dynamic EID assigment for dev1
    (eid, _, path, new) = await mctp.call_assign_endpoint(ep.lladdr)

    assert new

    bridge_obj = await dbus.get_proxy_object(MCTPD_C, path)
    props_iface = await bridge_obj.get_interface(DBUS_PROPERTIES_I)
    pool_end = await props_iface.call_get(MCTPD_ENDPOINT_BRIDGE_I, "PoolEnd")
    pool_size = pool_end.value - eid
    assert pool_size == max_pool_size

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_bridge_pool_assign_limited(nursery, dbus, sysnet):
    """Test that a limited pool is assigned if we run out of space for a full
    allocation
    """
    (min_dyn_eid, max_dyn_eid) = (8, 13)
    config = f"""
    [bus-owner]
    dynamic_eid_range = [{min_dyn_eid}, {max_dyn_eid}]
    """

    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    # Set up bridged endpoints as undiscovered EID 0; three bridged EPs,
    # which is larger than the available space
    for i in range(0, 3):
        br_ep = Endpoint(iface, bytes(), types=[0, 2])
        ep.add_bridged_ep(br_ep)
        mctpd.network.add_endpoint(br_ep)

    # consume middle eid from the range to dev2
    dev2 = Endpoint(iface, bytes([0x09]))
    mctpd.network.add_endpoint(dev2)
    (eid, _, path, new) = await mctp.call_assign_endpoint_static(
        dev2.lladdr, 10
    )
    assert new

    # dynamic EID assigment for dev1
    (eid, _, path, new) = await mctp.call_assign_endpoint(ep.lladdr)
    assert new
    assert ep.allocated_pool is not None
    # we should have the largest range possible; the 8,9-9 range is smaller
    # than the 11,12-13
    assert ep.allocated_pool == (12, 2)

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_assign_dynamic_eid_allocation_failure(dbus, mctpd):
    """During Allocate Endpoint ID exchange, return completion code failure
    to indicate no pool has been assigned to the bridge
    """

    class BridgeEndpoint(Endpoint):
        async def handle_mctp_control(self, sock, src_addr, msg):
            flags, opcode = msg[0:2]
            if opcode != 0x8:
                return await super().handle_mctp_control(sock, src_addr, msg)
            dst_addr = MCTPSockAddr.for_ep_resp(self, src_addr, sock.addr_ext)

            msg = bytes(
                [
                    flags & 0x1F,  # Rsp
                    0x08,  # opcode: Allocate Endpoint ID
                    0x01,  # cc: failure
                    0x01,  # allocation rejected
                    0x00,  # pool size
                    0x00,  # pool start
                ]
            )
            await sock.send(dst_addr, msg)

    iface = mctpd.system.interfaces[0]
    ep = BridgeEndpoint(iface, bytes([0x1E]))
    mctpd.network.add_endpoint(ep)
    # Set up downstream endpoints as undiscovered EID 0
    for i in range(0, 2):
        br_ep = Endpoint(iface, bytes(), types=[0, 2])
        ep.add_bridged_ep(br_ep)
        mctpd.network.add_endpoint(br_ep)
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    # dynamic EID assigment for dev1
    (eid, _, path, new) = await mctp.call_assign_endpoint(ep.lladdr)
    assert new
    # Interface should not be present for failed pool allocation
    with pytest.raises(asyncdbus.errors.InterfaceNotFoundError):
        bridge_obj = await dbus.get_proxy_object(MCTPD_C, path)
        await bridge_obj.get_interface(MCTPD_ENDPOINT_BRIDGE_I)


async def test_assign_without_bridge_range(dbus, sysnet, nursery):
    """Test assigning a non-bridge endpoint, when we don't have capacity for
    the speculatively-allocated bridge range
    """
    (dyn_eid_min, dyn_eid_max) = (10, 20)
    max_pool_size = (dyn_eid_max - dyn_eid_min) + 1
    config = f"""
    [bus-owner]
    dynamic_eid_range = [{dyn_eid_min}, {dyn_eid_max}]
    max_pool_size = {max_pool_size}
    """

    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]

    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    (eid, _, _, _) = await mctp.call_assign_endpoint(ep.lladdr)

    assert eid == dyn_eid_min
    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_bridge_pool_range_limited(dbus, sysnet, nursery):
    """Test that we can still allocate a bridge pool even though we may not have
    the maximum EID range available. The bridge pool's full allocation is still
    possible, since it is smaller than the configured max
    """
    # configure for:
    #     10: bridge A
    #  11-13: bridge A pool
    #     14: bridge B
    #  15-17: bridge B pool
    (dyn_eid_min, dyn_eid_max) = (10, 17)
    bridge_downstreams = 3
    # max pool size would consume more than half of the range, so bridge B
    # cannot be allocated this max
    max_pool_size = 5
    config = f"""
    [bus-owner]
    dynamic_eid_range = [{dyn_eid_min}, {dyn_eid_max}]
    max_pool_size = {max_pool_size}
    """

    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    bridges = [
        Endpoint(iface, bytes([0x30])),
        Endpoint(iface, bytes([0x31])),
    ]
    for bridge in bridges:
        mctpd.network.add_endpoint(bridge)
        for i in range(bridge_downstreams):
            bridge.add_bridged_ep(Endpoint(iface, bytes()))

    iface_obj = await mctpd_mctp_iface_obj(dbus, iface)
    for bridge in bridges:
        (eid, _, _, _) = await iface_obj.call_assign_endpoint(bridge.lladdr)
        assert bridge.allocated_pool is not None
        assert bridge.allocated_pool[1] == 3

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_get_message_types(dbus, mctpd, routed_ep):
    ep = routed_ep

    # Check default response when no responder registered
    cmd = MCTPControlCommand(True, 0, 0x05, bytes([0x00]))
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 05 00 01 00'

    # Register spdm responder with a random version
    mctp = await mctpd_mctp_base_iface_obj(dbus)
    await mctp.call_register_type_support(5, [0xF1F2F3F4])

    # Verify invalid msg type causes error
    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctp.call_register_type_support(0x0, [0xF1F2F3F4])
    assert str(ex.value) == "Invalid message type 0"
    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctp.call_register_type_support(0x7E, [0xF1F2F3F4])
    assert str(ex.value) == "Invalid message type 126"

    # Verify get message type response includes spdm
    cmd = MCTPControlCommand(True, 0, 0x05, bytes([0x00]))
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 05 00 02 00 05'

    # Verify version passed in dbus call is responded back
    cmd = MCTPControlCommand(True, 0, 0x04, bytes([0x05]))
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 04 00 01 f4 f3 f2 f1'


async def test_register_vdm_type_support_empty(mctpd, routed_ep):
    """Test RegisterVDMTypeSupport when no responders are registered"""
    ep = routed_ep

    # Verify error response when no VDM is registered
    cmd = MCTPControlCommand(True, 0, 0x06, bytes([0x00]))
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 06 02'


async def test_register_vdm_type_support_pcie_only(dbus, mctpd, routed_ep):
    """Test RegisterVDMTypeSupport when a single PCIe VDM is registered"""
    ep = routed_ep
    mctp = await mctpd_mctp_base_iface_obj(dbus)

    # Register PCIe VDM: format=0x00, VID=0xABCD, command_set=0x0001
    v_type = asyncdbus.Variant('q', 0xABCD)
    await mctp.call_register_vdm_type_support(0x00, v_type, 0x0001)

    # Verify Get Message Type Support response includes PCI VDM type
    cmd = MCTPControlCommand(True, 0, 0x05, bytes([0x00]))
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 05 00 02 00 7e'

    # Verify PCIe VDM (selector 0)
    cmd = MCTPControlCommand(True, 0, 0x06, bytes([0x00]))
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 06 00 ff 00 ab cd 00 01'

    # Verify error with incorrect selector
    cmd = MCTPControlCommand(True, 0, 0x06, bytes([0x05]))
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 06 02'


async def test_register_vdm_type_support_iana_only(dbus, mctpd, routed_ep):
    """Test RegisterVDMTypeSupport when a single IANA VDM is registered"""
    ep = routed_ep
    mctp = await mctpd_mctp_base_iface_obj(dbus)

    # Register IANA VDM: format=0x01, VID=0x1234ABCD, command_set=0x5678
    v_type = asyncdbus.Variant('u', 0x1234ABCD)
    await mctp.call_register_vdm_type_support(0x01, v_type, 0x5678)

    # Verify Get Message Type Support response includes IANA VDM type
    cmd = MCTPControlCommand(True, 0, 0x05, bytes([0x00]))
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 05 00 02 00 7f'

    # Verify IANA VDM (selector 0)
    cmd = MCTPControlCommand(True, 0, 0x06, bytes([0x00]))
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 06 00 ff 01 12 34 ab cd 56 78'


async def test_register_vdm_type_support_both(dbus, mctpd, routed_ep):
    """Test RegisterVDMTypeSupport when both IANA and PCI types are registered"""
    ep = routed_ep
    mctp = await mctpd_mctp_base_iface_obj(dbus)

    # Register IANA VDM: format=0x01, VID=0x1234ABCD, command_set=0x5678
    v_type = asyncdbus.Variant('u', 0x1234ABCD)
    await mctp.call_register_vdm_type_support(0x01, v_type, 0x5678)

    # Register PCI VDM: format=0x00, VID=0xABCD, command_set=0x5678
    v_type = asyncdbus.Variant('q', 0xABCD)
    await mctp.call_register_vdm_type_support(0x00, v_type, 0x5678)

    # Verify Get Message Type Support response includes both VDM types
    cmd = MCTPControlCommand(True, 0, 0x05, bytes([0x00]))
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 05 00 03 00 7e 7f'

    # we assume ordering of IANA vs PCI here, but current mctpd will
    # preserve that.
    # Verify IANA VDM (selector 0)
    cmd = MCTPControlCommand(True, 0, 0x06, bytes([0x00]))
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 06 00 01 01 12 34 ab cd 56 78'

    # Verify PCI VDM (selector 1)
    cmd = MCTPControlCommand(True, 0, 0x06, bytes([0x01]))
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 06 00 ff 00 ab cd 56 78'


async def test_register_vdm_type_support_dbus_disconnect(mctpd, routed_ep):
    """Test RegisterVDMTypeSupport with dbus disconnect"""
    ep = routed_ep

    # Verify error response when no VDM is registered
    cmd = MCTPControlCommand(True, 0, 0x06, bytes([0x00]))
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 06 02'

    async with asyncdbus.MessageBus().connect() as temp_bus:
        mctp = await mctpd_mctp_base_iface_obj(temp_bus)

        # Register PCIe VDM: format=0x00, VID=0xABCD, command_set=1 and 2
        v_type = asyncdbus.Variant('q', 0xABCD)
        await mctp.call_register_vdm_type_support(0x00, v_type, 0x0001)
        await mctp.call_register_vdm_type_support(0x00, v_type, 0x0002)

        # Verify PCIe VDM (selector 0)
        cmd = MCTPControlCommand(True, 0, 0x06, bytes([0x00]))
        rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
        assert rsp.hex(' ') == '00 06 00 01 00 ab cd 00 01'
        # Verify PCIe VDM (selector 1)
        cmd = MCTPControlCommand(True, 0, 0x06, bytes([0x01]))
        rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
        assert rsp.hex(' ') == '00 06 00 ff 00 ab cd 00 02'

        # Verify GetMsgType includes VDM
        cmd = MCTPControlCommand(True, 0, 0x05)
        rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
        assert rsp.hex(' ') == '00 05 00 02 00 7e'

    # Give mctpd a moment to process the disconnection
    await trio.sleep(0.1)

    # Verify VDM type is removed after disconnect
    cmd = MCTPControlCommand(True, 0, 0x06, bytes([0x00]))
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 06 02'  # Should be error again

    # Verify GetMsgType has only control command
    cmd = MCTPControlCommand(True, 0, 0x05)
    rsp = await ep.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 05 00 01 00'


async def test_register_vdm_type_support_errors(dbus, mctpd):
    """Test RegisterVDMTypeSupport error handling"""
    mctp = await mctpd_mctp_base_iface_obj(dbus)

    # Verify DBus call fails with invalid format 0x02
    v_type = asyncdbus.Variant('q', 0xABCD)
    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctp.call_register_vdm_type_support(0x02, v_type, 0x0001)
    assert "Unsupported VID format" in str(ex.value)

    # Verify incorrect VID type raises error
    v_type = asyncdbus.Variant('u', 0xABCDEF12)
    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctp.call_register_vdm_type_support(0x00, v_type, 0x0001)
    assert "Expected format is PCIe but variant contains" in str(ex.value)

    v_type = asyncdbus.Variant('q', 0xABCD)
    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctp.call_register_vdm_type_support(0x01, v_type, 0x5678)
    assert "Expected format is IANA but variant contains" in str(ex.value)

    # Verify duplicate VDM raises error
    await mctp.call_register_vdm_type_support(0x00, v_type, 0x0001)
    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctp.call_register_vdm_type_support(0x00, v_type, 0x0001)
    assert str(ex.value) == "VDM type already registered"


async def test_query_peer_properties_retry_timeout(nursery, dbus, sysnet):
    class LossyEndpoint(Endpoint):
        """An endpoint object that may drop a specific number (timeout_count)
        of MCTP Control Protocol requests.
        """

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.timeout_count = 0
            self.timeout_opcode = 0x05  # Get Message Type Support

        async def handle_mctp_control(self, sock, addr, data):
            rq = data[0] & 0x80
            opcode = data[1]
            if rq and opcode == self.timeout_opcode and self.timeout_count:
                self.timeout_count -= 1
                return
            return await super().handle_mctp_control(sock, addr, data)

    # activate mctpd
    mctpd = MctpdWrapper(dbus, sysnet)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    # define expected message types
    # add a normal endpoint to network
    expected_types = [0, 1, 2]
    ep = LossyEndpoint(iface, bytes([0x1A]), eid=15, types=expected_types)
    mctpd.network.add_endpoint(ep)

    # call setup_endpoint on ep, which will allocate a object path for it
    (eid, net, path, new) = await mctp.call_setup_endpoint(ep.lladdr)

    objep = await mctpd_mctp_endpoint_common_obj(dbus, path)
    objtypes = list(await objep.get_supported_message_types())
    objtypes.sort()
    assert objtypes == expected_types

    ep.lladdr = bytes([0x1B])  # change lladdr to force retry
    ep.timeout_count = 2  # timeout twice before responding

    # call setup_endpoint again, which will trigger query of peer properties
    (eid, net, path, new) = await mctp.call_setup_endpoint(ep.lladdr)

    # timeout twice does not prevent us from getting the correct message types
    objep = await mctpd_mctp_endpoint_common_obj(dbus, path)
    objtypes = list(await objep.get_supported_message_types())
    objtypes.sort()
    assert objtypes == expected_types

    ep.lladdr = bytes([0x1C])  # change lladdr to force retry
    ep.timeout_count = 5  # timeout five times before responding

    # call setup_endpoint again, which will fail on the types query
    with pytest.raises(asyncdbus.errors.DBusError):
        await mctp.call_setup_endpoint(ep.lladdr)

    # exit mctpd
    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_query_peer_properties_same_iid_on_retry(nursery, dbus, sysnet):
    """Verify that retries for query_peer_properties reuse the same IID.

    Per DSP0237 Table 9, a retry is a retransmission of the same MCTP control
    message and must use the same instance ID (IID) within MT4.
    """

    class IIDTrackingEndpoint(Endpoint):
        """Drop the first Get Message Type Support request, record all IIDs seen."""

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.seen_iids = []
            self.drop_next = True

        async def handle_mctp_control(self, sock, addr, data):
            rq = data[0] & 0x80
            opcode = data[1]
            iid = data[0] & 0x1F
            if rq and opcode == 0x05:  # Get Message Type Support
                self.seen_iids.append(iid)
                if self.drop_next:
                    self.drop_next = False
                    return  # simulate timeout
            return await super().handle_mctp_control(sock, addr, data)

    mctpd = MctpdWrapper(dbus, sysnet)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    ep = IIDTrackingEndpoint(iface, bytes([0x1A]), eid=15, types=[0, 1, 2])
    mctpd.network.add_endpoint(ep)

    await mctp.call_setup_endpoint(ep.lladdr)

    # Two Get Message Type Support requests: initial + one retry
    assert len(ep.seen_iids) == 2
    # Both must carry the same IID
    assert ep.seen_iids[0] == ep.seen_iids[1], (
        f"IID changed across retry: {ep.seen_iids[0]:#04x} -> {ep.seen_iids[1]:#04x}"
    )

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_bridged_endpoint_poll(dbus, sysnet, nursery, autojump_clock):
    """Test that we use endpoint poll interval from the config and
    that we discover bridged endpoints via polling
    """

    poll_interval = 2500
    config = f"""
    [bus-owner]
    endpoint_poll_ms = {poll_interval}
    """

    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    bridged_ep = [
        Endpoint(iface, bytes(), types=[0, 1]),
        Endpoint(iface, bytes(), types=[0, 1]),
    ]
    for bep in bridged_ep:
        mctpd.network.add_endpoint(bep)
        ep.add_bridged_ep(bep)

    mctp_obj = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_objmgr = await mctp_obj.get_interface(DBUS_OBJECT_MANAGER_I)
    endpoint_added = trio.Semaphore(initial_value=0)

    # We expect two bridged endpoints to be discovered
    expected_bridged_eps = len(bridged_ep)
    bridged_endpoints_found = []

    def ep_added(ep_path, content):
        if MCTPD_ENDPOINT_I in content:
            bridged_endpoints_found.append(ep_path)
            endpoint_added.release()

    await mctp_objmgr.on_interfaces_added(ep_added)
    (eid, _, path, new) = await mctp.call_assign_endpoint(ep.lladdr)
    assert new

    # Wait for all expected bridged endpoints to be discovered
    with trio.move_on_after(poll_interval / 1000 * 2) as expected:
        for i in range(expected_bridged_eps):
            await endpoint_added.acquire()

    # Verify we found all expected bridged endpoints
    assert not expected.cancelled_caught, (
        "Timeout waiting for bridged endpoints"
    )
    assert len(bridged_endpoints_found) == expected_bridged_eps

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_bridged_endpoint_remove(dbus, sysnet, nursery, autojump_clock):
    """Test that all downstream endpoints are removed when the bridge
    endpoint is removed
    """

    poll_interval = 2500
    config = f"""
    [bus-owner]
    endpoint_poll_ms = {poll_interval}
    """

    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    bridged_ep = [
        Endpoint(iface, bytes(), types=[0, 1]),
        Endpoint(iface, bytes(), types=[0, 1]),
    ]
    for bep in bridged_ep:
        mctpd.network.add_endpoint(bep)
        ep.add_bridged_ep(bep)

    (eid, _, path, new) = await mctp.call_assign_endpoint(ep.lladdr)
    assert new

    # Wait for the bridged endpoints to be discovered
    await trio.sleep((poll_interval * 2) / 1000)
    removed = trio.Semaphore(initial_value=0)
    removed_eps = []

    # Capture the removed endpoints
    def ep_removed(ep_path, interfaces):
        if MCTPD_ENDPOINT_I in interfaces:
            removed.release()
            removed_eps.append(ep_path)

    mctp_obj = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_objmgr = await mctp_obj.get_interface(DBUS_OBJECT_MANAGER_I)
    await mctp_objmgr.on_interfaces_removed(ep_removed)

    # Remove the bridge endpoint
    bridge_obj = await mctpd_mctp_endpoint_control_obj(dbus, path)
    await bridge_obj.call_remove()

    # Assert that all downstream endpoints were removed
    assert len(removed_eps) == (len(bridged_ep) + 1)
    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_bridged_learn_endpoint_remove(dbus, mctpd):
    """Test that removing a bridge node removes downstream endpoints learned
    via LearnEndpoint.
    """
    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]
    br_ep = Endpoint(iface, bytes(), eid=10, types=[0, 2])
    ep.add_bridged_ep(br_ep)
    mctpd.network.add_endpoint(br_ep)

    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    (bridge_eid, _, bridge_path, new) = await mctp.call_assign_endpoint(
        ep.lladdr
    )
    assert new
    assert ep.allocated_pool is not None

    await mctpd.system.add_route(mctpd.system.Route(br_ep.eid, 1, iface=iface))
    await mctpd.system.add_neighbour(
        mctpd.system.Neighbour(iface, ep.lladdr, br_ep.eid)
    )

    net = await mctpd_mctp_network_obj(dbus, iface.net)
    (downstream_path, new_ds) = await net.call_learn_endpoint(br_ep.eid)
    assert new_ds

    ds_obj = await mctpd_mctp_endpoint_common_obj(dbus, downstream_path)
    assert ds_obj is not None

    bridge_obj = await mctpd_mctp_endpoint_control_obj(dbus, bridge_path)
    await bridge_obj.call_remove()

    with pytest.raises(asyncdbus.errors.DBusError):
        await mctpd_mctp_endpoint_common_obj(dbus, downstream_path)


async def test_bridged_endpoint_poll_stop(
    dbus, sysnet, nursery, autojump_clock
):
    """Test that polling stops once endponit has been discovered"""
    poll_interval = 2500
    config = f"""
    [bus-owner]
    endpoint_poll_ms = {poll_interval}
    """

    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    poll_count = 0

    class BridgedEndpoint(Endpoint):
        async def handle_mctp_control(self, sock, src_addr, msg):
            flags, opcode = msg[0:2]
            if opcode == 0x2:  # Get Endpoint ID
                nonlocal poll_count
                poll_count += 1
            return await super().handle_mctp_control(sock, src_addr, msg)

    bridged_ep = BridgedEndpoint(iface, bytes(), types=[0, 1])
    mctpd.network.add_endpoint(bridged_ep)
    ep.add_bridged_ep(bridged_ep)

    (eid, _, path, new) = await mctp.call_assign_endpoint(ep.lladdr)
    assert new

    mctp_obj = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_objmgr = await mctp_obj.get_interface(DBUS_OBJECT_MANAGER_I)
    endpoint_added = trio.Semaphore(initial_value=0)
    poll_count_by_discovery = 0

    def ep_added(ep_path, content):
        if MCTPD_ENDPOINT_I in content:
            nonlocal poll_count_by_discovery
            poll_count_by_discovery = poll_count
            endpoint_added.release()

    await mctp_objmgr.on_interfaces_added(ep_added)

    # Wait longer than the poll interval for the bridged endpoint
    # to be discovered
    await trio.sleep(poll_interval / 1000)

    # We should have only poll until the discovery thus count should
    # be the same even after longer wait.
    assert poll_count == poll_count_by_discovery

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_bridged_endpoint_poll_continue(
    dbus, sysnet, nursery, autojump_clock
):
    """Test that polling continues until the endpoint is discovered"""
    poll_interval = 2500
    config = f"""
    [bus-owner]
    endpoint_poll_ms = {poll_interval}
    """

    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    ep = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)
    poll_count = 0

    class BridgedEndpoint(Endpoint):
        async def handle_mctp_control(self, sock, src_addr, msg):
            flags, opcode = msg[0:2]
            # dont respond to simiulate device not accessible
            # but increment poll count for the Get Endpoint ID
            if opcode == 0x2:  # Get Endpoint ID
                nonlocal poll_count
                poll_count += 1
            return None

    bridged_ep = BridgedEndpoint(iface, bytes(), types=[0, 1])
    mctpd.network.add_endpoint(bridged_ep)
    ep.add_bridged_ep(bridged_ep)

    (eid, _, path, new) = await mctp.call_assign_endpoint(ep.lladdr)
    assert new

    # Wait for sometime to continue polling
    await trio.sleep(poll_interval / 1000)

    poll_count_before = poll_count
    # Wait more to see if poll count increments
    await trio.sleep(1)
    assert poll_count > poll_count_before

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_iface_config_none(dbus, sysnet, nursery):
    """Test that our interface config tests are functional"""
    config = """
    role = "unknown"
    """
    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = await mctpd_mctp_iface_control_obj(dbus, mctpd.system.interfaces[0])
    role = await iface.get_role()
    assert role == "Unknown"
    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_iface_config_match_all(dbus, sysnet, nursery):
    """Test that our interface config tests are functional"""
    config = """
    role = "unknown"
    [[interface]]
    match = "all"
    role = "bus-owner"
    """
    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = await mctpd_mctp_iface_control_obj(dbus, mctpd.system.interfaces[0])
    role = await iface.get_role()
    assert role == "BusOwner"
    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_iface_config_match_phys_binding(dbus, sysnet, nursery):
    """Test that we can match an interface from a phys binding type"""
    config = """
    role = "unknown"
    [[interface]]
    match = { phys-type = "i2c" }
    role = "bus-owner"
    """

    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    iface = mctpd.system.interfaces[0]
    iface.phys_binding = PhysicalBinding.SMBUS

    await mctpd.start_mctpd(nursery)

    iface = await mctpd_mctp_iface_control_obj(dbus, iface)
    role = await iface.get_role()
    assert role == "BusOwner"

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_iface_config_match_path_exact(dbus, sysnet, nursery):
    """Test that we can match an interface from an exact path"""
    config = """
    role = "unknown"
    [[interface]]
    match = { path = "/devices/virtual/mctp0" }
    role = "bus-owner"
    """

    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = await mctpd_mctp_iface_control_obj(dbus, mctpd.system.interfaces[0])
    role = await iface.get_role()
    assert role == "BusOwner"

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_iface_config_nomatch_path(dbus, sysnet, nursery):
    """Test that we do not match an interface from an exact (non-matching)
    path
    """
    config = """
    role = "unknown"
    [[interface]]
    match = { path = "/devices/virtual/mctp1" }
    role = "bus-owner"
    """

    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = await mctpd_mctp_iface_control_obj(dbus, mctpd.system.interfaces[0])
    role = await iface.get_role()
    assert role == "Unknown"
    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_iface_config_match_path_glob(dbus, sysnet, nursery):
    """Test that we can match an interface from a globbed path"""
    config = """
    role = "unknown"
    [[interface]]
    match = { path = "/devices/virtual/mctp*" }
    role = "bus-owner"
    """

    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = await mctpd_mctp_iface_control_obj(dbus, mctpd.system.interfaces[0])
    role = await iface.get_role()
    assert role == "BusOwner"

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_iface_config_match_path_none(dbus, sysnet, nursery):
    """Test that we can handle a missing sysfs path, not matching anything"""
    config = """
    role = "unknown"
    [[interface]]
    match = { path = "*" }
    role = "bus-owner"
    """

    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    mctpd.system.interfaces[0].sysfs_path = None
    await mctpd.start_mctpd(nursery)

    iface = await mctpd_mctp_iface_control_obj(dbus, mctpd.system.interfaces[0])
    role = await iface.get_role()
    assert role != "BusOwner"

    res = await mctpd.stop_mctpd()
    assert res == 0


async def _setup_bridge_with_downstream(
    dbus, sysnet, nursery, num_downstream=1, downstream_factory=None
):
    """Start mctpd, assign a bridge endpoint, wait for downstream discovery.

    downstream_factory(iface) may be given to construct each downstream
    endpoint; by default a plain Endpoint is used.
    """
    _DOWNSTREAM_POLL_MS = 2500
    config = f"""
    [bus-owner]
    endpoint_poll_ms = {_DOWNSTREAM_POLL_MS}
    """
    mctpd = MctpdWrapper(dbus, sysnet, config=config)
    await mctpd.start_mctpd(nursery)

    iface = mctpd.system.interfaces[0]
    bridge_ep = mctpd.network.endpoints[0]
    mctp = await mctpd_mctp_iface_obj(dbus, iface)

    downstream_eps = []
    for _ in range(num_downstream):
        if downstream_factory:
            bep = downstream_factory(iface)
        else:
            bep = Endpoint(iface, bytes(), types=[0])
        mctpd.network.add_endpoint(bep)
        bridge_ep.add_bridged_ep(bep)
        downstream_eps.append(bep)

    # Subscribe to InterfacesAdded AFTER assign_endpoint returns so we don't
    # accidentally match the bridge's own Endpoint1 signal (emitted before its
    # separate Bridge1 signal, so it would pass the downstream filter).
    (_, _, _, new) = await mctp.call_assign_endpoint(bridge_ep.lladdr)
    assert new

    mctp_obj = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_objmgr = await mctp_obj.get_interface(DBUS_OBJECT_MANAGER_I)

    downstream_paths = []
    discovered = trio.Semaphore(initial_value=0)

    def ep_added(ep_path, content):
        if (
            MCTPD_ENDPOINT_I in content
            and MCTPD_ENDPOINT_BRIDGE_I not in content
        ):
            downstream_paths.append(ep_path)
            discovered.release()

    await mctp_objmgr.on_interfaces_added(ep_added)

    with trio.move_on_after(_DOWNSTREAM_POLL_MS / 1000 * 3) as scope:
        for _ in range(num_downstream):
            await discovered.acquire()

    assert not scope.cancelled_caught, (
        "Timed out waiting for downstream EP discovery"
    )

    return mctpd, bridge_ep, downstream_eps, downstream_paths


async def test_recover_downstream_present(
    dbus, sysnet, nursery, autojump_clock
):
    """Test Downstream peer still alive: recovery transitions Connectivity to Available."""
    _DOWNSTREAM_TRECLAIM = 5
    (
        mctpd,
        bridge_ep,
        downstream_eps,
        downstream_paths,
    ) = await _setup_bridge_with_downstream(dbus, sysnet, nursery)

    ds_path = downstream_paths[0]
    ep_obj = await dbus.get_proxy_object(MCTPD_C, ds_path)
    ep_props = await ep_obj.get_interface(DBUS_PROPERTIES_I)
    ep_cc = await ep_obj.get_interface(MCTPD_ENDPOINT_I)

    recovered = trio.Semaphore(initial_value=0)

    def on_connectivity_changed(iface, changed, _invalidated):
        if iface == MCTPD_ENDPOINT_I and 'Connectivity' in changed:
            if changed['Connectivity'].value == 'Available':
                recovered.release()

    await ep_props.on_properties_changed(on_connectivity_changed)
    await ep_cc.call_recover()

    with trio.move_on_after(4 * _DOWNSTREAM_TRECLAIM) as scope:
        await recovered.acquire()

    assert not scope.cancelled_caught, (
        "Downstream peer did not recover to Available"
    )

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_recover_downstream_no_get_uuid(
    dbus, sysnet, nursery, autojump_clock
):
    """Test a downstream peer that does not implement Get Endpoint UUID:
    a successful liveness probe is sufficient for recovery."""
    _DOWNSTREAM_TRECLAIM = 5
    (
        mctpd,
        bridge_ep,
        downstream_eps,
        downstream_paths,
    ) = await _setup_bridge_with_downstream(
        dbus,
        sysnet,
        nursery,
        downstream_factory=lambda iface: CommandUnimplementedEndpoint(
            0x03, iface, bytes(), types=[0]
        ),
    )

    ds_path = downstream_paths[0]
    ep_obj = await dbus.get_proxy_object(MCTPD_C, ds_path)
    ep_props = await ep_obj.get_interface(DBUS_PROPERTIES_I)
    ep_cc = await ep_obj.get_interface(MCTPD_ENDPOINT_I)

    mctp_obj = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_objmgr = await mctp_obj.get_interface(DBUS_OBJECT_MANAGER_I)

    recovered = trio.Semaphore(initial_value=0)
    removed = []

    def on_connectivity_changed(iface, changed, _invalidated):
        if iface == MCTPD_ENDPOINT_I and 'Connectivity' in changed:
            if changed['Connectivity'].value == 'Available':
                recovered.release()

    def on_removed(path, interfaces):
        if path == ds_path:
            removed.append(path)

    await ep_props.on_properties_changed(on_connectivity_changed)
    await mctp_objmgr.on_interfaces_removed(on_removed)
    await ep_cc.call_recover()

    with trio.move_on_after(4 * _DOWNSTREAM_TRECLAIM) as scope:
        await recovered.acquire()

    assert not scope.cancelled_caught, (
        "Downstream peer without Get Endpoint UUID did not recover"
    )
    assert not removed, "Downstream peer was removed during recovery"

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_recover_downstream_removed(
    dbus, sysnet, nursery, autojump_clock
):
    """Test if downstream peer gone while bridge is up: peer is removed after all retries."""
    _DOWNSTREAM_TRECLAIM = 5
    (
        mctpd,
        bridge_ep,
        downstream_eps,
        downstream_paths,
    ) = await _setup_bridge_with_downstream(dbus, sysnet, nursery)

    ds_path = downstream_paths[0]
    ep_obj = await dbus.get_proxy_object(MCTPD_C, ds_path)
    ep_props = await ep_obj.get_interface(DBUS_PROPERTIES_I)
    ep_cc = await ep_obj.get_interface(MCTPD_ENDPOINT_I)

    degraded = trio.Semaphore(initial_value=0)
    removed = trio.Semaphore(initial_value=0)

    def on_connectivity_changed(iface, changed, _invalidated):
        if iface == MCTPD_ENDPOINT_I and 'Connectivity' in changed:
            if changed['Connectivity'].value == 'Degraded':
                degraded.release()

    await ep_props.on_properties_changed(on_connectivity_changed)

    mctp_obj = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_objmgr = await mctp_obj.get_interface(DBUS_OBJECT_MANAGER_I)

    def on_ep_removed(ep_path, interfaces):
        if ep_path == ds_path and MCTPD_ENDPOINT_I in interfaces:
            removed.release()

    await mctp_objmgr.on_interfaces_removed(on_ep_removed)

    # Disconnect downstream — bridge mock stops routing EID-addressed packets to it.
    bridge_ep.bridged_eps.remove(downstream_eps[0])

    await ep_cc.call_recover()

    with trio.move_on_after(4 * _DOWNSTREAM_TRECLAIM) as scope:
        await removed.acquire()
        await degraded.acquire()

    assert not scope.cancelled_caught, (
        "Downstream peer was not removed after losing connectivity"
    )

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_recover_downstream_bridge_unreachable(
    dbus, sysnet, nursery, autojump_clock
):
    """Test if bridge unreachable: downstream peer is removed when physical probe fails."""
    _DOWNSTREAM_TRECLAIM = 5
    (
        mctpd,
        bridge_ep,
        downstream_eps,
        downstream_paths,
    ) = await _setup_bridge_with_downstream(dbus, sysnet, nursery)

    ds_path = downstream_paths[0]
    ep_obj = await dbus.get_proxy_object(MCTPD_C, ds_path)
    ep_props = await ep_obj.get_interface(DBUS_PROPERTIES_I)
    ep_cc = await ep_obj.get_interface(MCTPD_ENDPOINT_I)

    degraded = trio.Semaphore(initial_value=0)
    removed = trio.Semaphore(initial_value=0)

    def on_connectivity_changed(iface, changed, _invalidated):
        if iface == MCTPD_ENDPOINT_I and 'Connectivity' in changed:
            if changed['Connectivity'].value == 'Degraded':
                degraded.release()

    await ep_props.on_properties_changed(on_connectivity_changed)

    mctp_obj = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_objmgr = await mctp_obj.get_interface(DBUS_OBJECT_MANAGER_I)

    def on_ep_removed(ep_path, interfaces):
        if ep_path == ds_path and MCTPD_ENDPOINT_I in interfaces:
            removed.release()

    await mctp_objmgr.on_interfaces_removed(on_ep_removed)

    mctpd.network.endpoints.remove(bridge_ep)

    await ep_cc.call_recover()

    with trio.move_on_after(4 * _DOWNSTREAM_TRECLAIM) as scope:
        await removed.acquire()
        await degraded.acquire()

    assert not scope.cancelled_caught, (
        "Downstream peer was not removed after bridge became unreachable"
    )

    res = await mctpd.stop_mctpd()
    assert res == 0


async def test_recover_downstream_exchange(
    dbus, sysnet, nursery, autojump_clock
):
    """Test if bridge reassigns pool EID to a new device, old peer removed, new peer added."""
    _DOWNSTREAM_TRECLAIM = 5
    (
        mctpd,
        bridge_ep,
        downstream_eps,
        downstream_paths,
    ) = await _setup_bridge_with_downstream(dbus, sysnet, nursery)

    ds_path = downstream_paths[0]
    ep_obj = await dbus.get_proxy_object(MCTPD_C, ds_path)
    ep_props = await ep_obj.get_interface(DBUS_PROPERTIES_I)
    ep_cc = await ep_obj.get_interface(MCTPD_ENDPOINT_I)

    degraded = trio.Semaphore(initial_value=0)
    removed = trio.Semaphore(initial_value=0)
    added = trio.Semaphore(initial_value=0)
    added_uuid = []

    def on_connectivity_changed(iface, changed, _invalidated):
        if iface == MCTPD_ENDPOINT_I and 'Connectivity' in changed:
            if changed['Connectivity'].value == 'Degraded':
                degraded.release()

    await ep_props.on_properties_changed(on_connectivity_changed)

    mctp_obj = await dbus.get_proxy_object(MCTPD_C, MCTPD_MCTP_P)
    mctp_objmgr = await mctp_obj.get_interface(DBUS_OBJECT_MANAGER_I)

    def on_ep_removed(ep_path, interfaces):
        if ep_path == ds_path and MCTPD_ENDPOINT_I in interfaces:
            removed.release()

    def on_ep_added(ep_path, content):
        if ep_path == ds_path and MCTPD_ENDPOINT_I in content:
            if OPENBMC_UUID_I in content and 'UUID' in content[OPENBMC_UUID_I]:
                added_uuid.append(content[OPENBMC_UUID_I]['UUID'].value)
            added.release()

    await mctp_objmgr.on_interfaces_removed(on_ep_removed)
    await mctp_objmgr.on_interfaces_added(on_ep_added)

    old_ds = downstream_eps[0]
    new_ds = Endpoint(old_ds.iface, bytes(), types=[0])
    new_ds.eid = old_ds.eid  # same pool EID, fresh UUID

    bridge_ep.bridged_eps.remove(old_ds)
    bridge_ep.bridged_eps.append(new_ds)
    mctpd.network.add_endpoint(new_ds)

    await ep_cc.call_recover()

    with trio.move_on_after(4 * _DOWNSTREAM_TRECLAIM) as scope:
        await removed.acquire()
        await added.acquire()
        await degraded.acquire()

    assert not scope.cancelled_caught, (
        "Downstream peer exchange did not emit Remove + Add"
    )

    # Verify the re-added peer carries the new device's UUID, not the old one.
    assert added_uuid, "InterfacesAdded did not include a UUID property"
    assert added_uuid[0] == str(new_ds.uuid), (
        f"New peer UUID {added_uuid[0]!r} does not match "
        f"replacement device UUID {new_ds.uuid!r}"
    )

    res = await mctpd.stop_mctpd()
    assert res == 0
