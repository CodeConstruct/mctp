import pytest
import asyncdbus
import trio
from mctp_test_utils import (
    mctpd_mctp_iface_control_obj,
    mctpd_mctp_iface_endpoint_obj,
    mctpd_mctp_endpoint_control_obj,
)
from mctpenv import (
    Endpoint,
    MCTPControlCommand,
    MCTPSockAddr,
    Network,
    PhysicalBinding,
    Sysnet,
    System,
)


"""Simple endpoint setup.

Contains one interface (lladdr 0x1d), and one bus-owner (lladdr 0x1d, eid 8),
that reports support for MCTP control and PLDM.
"""


@pytest.fixture
def config():
    return """
    role = "endpoint"
    """


@pytest.fixture
async def iface():
    return System.Interface("mctp0", 1, 1, bytes([0x1D]), 68, 254, True)


@pytest.fixture
async def sysnet(iface):
    system = System()
    await system.add_interface(iface)
    network = Network()
    network.add_endpoint(Endpoint(iface, bytes([0x10]), eid=8))
    return Sysnet(system, network)


async def test_endpoint_role(dbus, mctpd):
    """Test if mctpd is running as an endpoint"""
    obj = await mctpd_mctp_iface_control_obj(dbus, mctpd.system.interfaces[0])
    role = await obj.get_role()
    assert str(role) == "Endpoint"


async def test_respond_get_eid_with_no_eid(dbus, mctpd):
    """mctpd returns null EID on no EID"""
    bo = mctpd.network.endpoints[0]

    assert len(mctpd.system.addresses) == 0

    # no EID yet
    cmd = MCTPControlCommand(True, 0, 0x02)
    rsp = await bo.send_control(mctpd.network.mctp_socket, cmd)
    assert rsp.hex(' ') == '00 02 00 00 02 00'


async def test_accept_set_eid(dbus, mctpd):
    """Test if mctpd accepts Set EID when no EID"""
    bo = mctpd.network.endpoints[0]

    assert len(mctpd.system.addresses) == 0

    # no EID yet
    rsp = await bo.send_control(
        mctpd.network.mctp_socket, MCTPControlCommand(True, 0, 0x02)
    )
    assert rsp.hex(' ') == '00 02 00 00 02 00'

    # set EID = 42
    rsp = await bo.send_control(
        mctpd.network.mctp_socket,
        MCTPControlCommand(True, 0, 0x01, bytes([0x00, 0x42])),
    )
    assert rsp.hex(' ') == '00 01 00 00 42 00'

    # get EID, expect receive 42 back
    rsp = await bo.send_control(
        mctpd.network.mctp_socket, MCTPControlCommand(True, 0, 0x02)
    )
    assert rsp.hex(' ') == '00 02 00 42 02 00'


async def test_accept_multiple_set_eids_for_single_interface(dbus, mctpd):
    bo = mctpd.network.endpoints[0]

    assert len(mctpd.system.addresses) == 0

    # if we are only reachable through one interfaces,
    # accept all Set EIDs
    assert len(mctpd.system.interfaces) == 1

    # no EID yet
    rsp = await bo.send_control(
        mctpd.network.mctp_socket, MCTPControlCommand(True, 0, 0x02)
    )
    assert rsp.hex(' ') == '00 02 00 00 02 00'

    # set EID = 42
    first_eid = 42
    rsp = await bo.send_control(
        mctpd.network.mctp_socket,
        MCTPControlCommand(True, 0, 0x01, bytes([0x00, first_eid])),
    )
    assert rsp.hex(' ') == f'00 01 00 00 {first_eid:02x} 00'

    # get EID, expect receive 42 back
    rsp = await bo.send_control(
        mctpd.network.mctp_socket, MCTPControlCommand(True, 0, 0x02)
    )
    assert rsp.hex(' ') == f'00 02 00 {first_eid:02x} 02 00'

    # set EID = 66
    second_eid = 66
    rsp = await bo.send_control(
        mctpd.network.mctp_socket,
        MCTPControlCommand(True, 0, 0x01, bytes([0x00, second_eid])),
    )
    assert rsp.hex(' ') == f'00 01 00 00 {second_eid:02x} 00'

    # get EID, expect receive 66 back
    rsp = await bo.send_control(
        mctpd.network.mctp_socket, MCTPControlCommand(True, 0, 0x02)
    )
    assert rsp.hex(' ') == f'00 02 00 {second_eid:02x} 02 00'

    # expect previous EID removed on D-Bus
    with pytest.raises(asyncdbus.errors.DBusError) as ex:
        await mctpd_mctp_endpoint_control_obj(
            dbus,
            f"/au/com/codeconstruct/mctp1/networks/1/endpoints/{first_eid}",
        )
    assert (
        str(ex.value)
        == f"Unknown object '/au/com/codeconstruct/mctp1/networks/1/endpoints/{first_eid}'."
    )

    # expect new EID on D-Bus
    assert await mctpd_mctp_endpoint_control_obj(
        dbus, f"/au/com/codeconstruct/mctp1/networks/1/endpoints/{second_eid}"
    )


class TestRoutingTableDiscovery:
    @pytest.fixture
    def config(self, request):
        return getattr(request, 'param', 'role = "endpoint"')

    class BusOwner(Endpoint):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.polled = trio.Event()
            self.entries = []
            self.pages = {}
            self.requests = []
            self.bad_responses = 0

        async def handle_mctp_message(self, sock, addr, data):
            if addr.eid not in (0, self.eid):
                for endpoint in self.bridged_eps:
                    if addr.eid == endpoint.eid or getattr(
                        endpoint, 'bridged_eps', []
                    ):
                        await endpoint.handle_mctp_message(sock, addr, data)
                return
            await super().handle_mctp_message(sock, addr, data)

        async def handle_mctp_control(self, sock, addr, data):
            if data[1] != 0x0A:
                return await super().handle_mctp_control(sock, addr, data)
            reply = MCTPSockAddr.for_ep_resp(self, addr, sock.addr_ext)
            self.requests.append(data[2])
            if self.bad_responses:
                self.bad_responses -= 1
                response = bytes([data[0] & 0x1F, 0x0A, 0, 0xFF, 1, 1])
            else:
                next_handle, entries = self.pages.get(
                    data[2], (0xFF, self.entries)
                )
                response = bytes(
                    [data[0] & 0x1F, 0x0A, 0, next_handle, len(entries)]
                )
                response += b''.join(entries)
            await sock.send(reply, response)
            self.polled.set()

    @pytest.fixture
    async def sysnet(self, iface):
        system = System()
        await system.add_interface(iface)
        network = Network()
        network.add_endpoint(self.BusOwner(iface, bytes([0x10]), eid=8))
        return Sysnet(system, network)

    async def test_poll_after_set_eid(self, mctpd, autojump_clock):
        bo = mctpd.network.endpoints[0]
        await bo.send_control(
            mctpd.network.mctp_socket,
            MCTPControlCommand(True, 0, 0x01, bytes([0x00, 42])),
        )
        with trio.move_on_after(3) as timeout:
            await bo.polled.wait()
        assert not timeout.cancelled_caught

    @pytest.mark.parametrize(
        'config',
        ['role = "endpoint"\n[mctp]\nrouting_table_polling_interval_ms = 0'],
        indirect=True,
    )
    async def test_poll_disabled(self, mctpd, autojump_clock):
        bo = mctpd.network.endpoints[0]
        await bo.send_control(
            mctpd.network.mctp_socket,
            MCTPControlCommand(True, 0, 0x01, bytes([0x00, 42])),
        )
        with trio.move_on_after(3) as timeout:
            await bo.polled.wait()
        assert timeout.cancelled_caught

    async def test_repeated_handle_does_not_loop(self, mctpd, autojump_clock):
        bo = mctpd.network.endpoints[0]
        bo.pages = {0: (0, [])}
        await bo.send_control(
            mctpd.network.mctp_socket,
            MCTPControlCommand(True, 0, 0x01, bytes([0x00, 42])),
        )
        with trio.fail_after(5):
            await bo.polled.wait()
            await trio.sleep(1)
        assert bo.requests == [0]

    async def test_publish_only_responsive_entries(
        self, dbus, mctpd, autojump_clock
    ):
        bo = mctpd.network.endpoints[0]
        bo.add_bridged_ep(Endpoint(bo.iface, bytes([0x11]), eid=10))
        bo.entries = [bytes([1, eid, 0, 0, 0, 1, eid]) for eid in (10, 11)]
        await bo.send_control(
            mctpd.network.mctp_socket,
            MCTPControlCommand(True, 0, 0x01, bytes([0x00, 42])),
        )
        with trio.fail_after(5):
            while True:
                try:
                    await mctpd_mctp_endpoint_control_obj(
                        dbus,
                        '/au/com/codeconstruct/mctp1/networks/1/endpoints/10',
                    )
                    break
                except asyncdbus.errors.DBusError:
                    await trio.sleep(0.1)
        await trio.sleep(1)
        with pytest.raises(asyncdbus.errors.DBusError):
            await mctpd_mctp_endpoint_control_obj(
                dbus, '/au/com/codeconstruct/mctp1/networks/1/endpoints/11'
            )

    async def test_multipage_nested_bridge(self, dbus, mctpd, autojump_clock):
        bo = mctpd.network.endpoints[0]
        bridge = self.BusOwner(bo.iface, bytes([0x12]), eid=12)
        endpoint = Endpoint(bo.iface, bytes([0x13]), eid=13)
        bo.add_bridged_ep(bridge)
        bridge.add_bridged_ep(endpoint)
        bo.pages = {
            0: (1, []),
            1: (0xFF, [bytes([1, 12, 0x80, 0, 0, 1, 0x12])]),
        }
        bridge.entries = [bytes([1, 13, 0, 0, 0, 1, 0x13])]
        await bo.send_control(
            mctpd.network.mctp_socket,
            MCTPControlCommand(True, 0, 0x01, bytes([0x00, 42])),
        )
        with trio.fail_after(5):
            while True:
                try:
                    await mctpd_mctp_endpoint_control_obj(
                        dbus,
                        '/au/com/codeconstruct/mctp1/networks/1/endpoints/13',
                    )
                    break
                except asyncdbus.errors.DBusError:
                    await trio.sleep(0.1)
        assert bo.requests[:2] == [0, 1]
        assert bridge.requests

    async def test_endpoint_range_skips_absent_eids(
        self, dbus, mctpd, autojump_clock
    ):
        bo = mctpd.network.endpoints[0]
        for eid in (20, 22):
            bo.add_bridged_ep(Endpoint(bo.iface, bytes([eid]), eid=eid))
        bo.entries = [bytes([3, 20, 0xC0, 0, 0, 1, 0x10])]
        await bo.send_control(
            mctpd.network.mctp_socket,
            MCTPControlCommand(True, 0, 0x01, bytes([0x00, 42])),
        )
        with trio.fail_after(10):
            for eid in (20, 22):
                while True:
                    try:
                        await mctpd_mctp_endpoint_control_obj(
                            dbus,
                            f'/au/com/codeconstruct/mctp1/networks/1/endpoints/{eid}',
                        )
                        break
                    except asyncdbus.errors.DBusError:
                        await trio.sleep(0.1)
        with pytest.raises(asyncdbus.errors.DBusError):
            await mctpd_mctp_endpoint_control_obj(
                dbus, '/au/com/codeconstruct/mctp1/networks/1/endpoints/21'
            )

    async def test_retry_after_malformed_response(
        self, dbus, mctpd, autojump_clock
    ):
        bo = mctpd.network.endpoints[0]
        bo.bad_responses = 1
        bo.add_bridged_ep(Endpoint(bo.iface, bytes([0x11]), eid=10))
        bo.entries = [bytes([1, 10, 0, 0, 0, 1, 0x11])]
        await bo.send_control(
            mctpd.network.mctp_socket,
            MCTPControlCommand(True, 0, 0x01, bytes([0x00, 42])),
        )
        with trio.fail_after(40):
            while True:
                try:
                    await mctpd_mctp_endpoint_control_obj(
                        dbus,
                        '/au/com/codeconstruct/mctp1/networks/1/endpoints/10',
                    )
                    break
                except asyncdbus.errors.DBusError:
                    await trio.sleep(1)
        assert len(bo.requests) >= 2


class TestDiscovery:
    @pytest.fixture
    async def iface(self):
        return System.Interface(
            "mctp0",
            1,
            1,
            bytes([0x1D]),
            68,
            254,
            True,
            PhysicalBinding.PCIE_VDM,
        )

    async def test_simple_discovery_sequence(self, dbus, mctpd):
        """Test simple Discovery sequence"""
        bo = mctpd.network.endpoints[0]

        assert len(mctpd.system.addresses) == 0

        # no EID yet
        rsp = await bo.send_control(
            mctpd.network.mctp_socket, MCTPControlCommand(True, 0, 0x02)
        )
        assert rsp.hex(' ') == '00 02 00 00 02 00'

        # BMC response to Prepare for Discovery
        rsp = await bo.send_control(
            mctpd.network.mctp_socket, MCTPControlCommand(True, 0, 0x0B)
        )
        assert rsp.hex(' ') == '00 0b 00'

        # BMC response to Endpoint Discovery
        rsp = await bo.send_control(
            mctpd.network.mctp_socket, MCTPControlCommand(True, 0, 0x0C)
        )
        assert rsp.hex(' ') == '00 0c 00'

        # set EID = 42
        eid = 42
        rsp = await bo.send_control(
            mctpd.network.mctp_socket,
            MCTPControlCommand(True, 0, 0x01, bytes([0x00, eid])),
        )
        assert rsp.hex(' ') == f'00 01 00 00 {eid:02x} 00'

        # BMC should contains two object paths: bus owner and itself
        assert await mctpd_mctp_endpoint_control_obj(
            dbus, f"/au/com/codeconstruct/mctp1/networks/1/endpoints/{bo.eid}"
        )
        assert await mctpd_mctp_endpoint_control_obj(
            dbus, f"/au/com/codeconstruct/mctp1/networks/1/endpoints/{eid}"
        )


class TestUnsupportedDiscovery:
    @pytest.fixture
    async def iface(self):
        return System.Interface(
            "mctp0", 1, 1, bytes([0x1D]), 68, 254, True, PhysicalBinding.SMBUS
        )

    async def test_simple(self, dbus, mctpd):
        """Discovery command on unsupported interface"""
        bo = mctpd.network.endpoints[0]

        # BMC response ERROR_UNSUPPORTED_CMD to Prepare for Discovery
        rsp = await bo.send_control(
            mctpd.network.mctp_socket, MCTPControlCommand(True, 0, 0x0B)
        )
        assert rsp.hex(' ') == '00 0b 05'


class DiscoveryNotifyFixtures:
    """Set up an endpoint and its bus owner for Discovery Notify tests."""

    # Example 6-byte I3C Provisional ID of the bus owner
    BO_PID = bytes([0x00, 0x6C, 0x90, 0x01, 0x23, 0x45])

    @pytest.fixture
    async def iface(self):
        return System.Interface(
            "mctp0", 1, 1, bytes([0x1D]), 68, 254, True, PhysicalBinding.I3C
        )

    @pytest.fixture
    async def sysnet(self, iface):
        system = System()
        await system.add_interface(iface)
        network = Network()
        network.add_endpoint(Endpoint(iface, self.BO_PID, eid=8))
        return Sysnet(system, network)


class TestDiscoveryNotifySetBusOwner(DiscoveryNotifyFixtures):
    async def test_bus_owner_set_discover_endpoint(self, dbus, mctpd):
        """Setting BusOwner lets the bus owner discover us."""
        iface = mctpd.system.interfaces[0]
        bo = mctpd.network.endpoints[0]

        ep = await mctpd_mctp_iface_endpoint_obj(dbus, iface)
        await ep.set_bus_owner(bo.lladdr)
        assert iface.lladdr in bo.discovered_devices

    async def test_bus_owner_set_discover_endpoint_change(self, dbus, mctpd):
        """Setting a different bus owner will trigger re-discovery."""
        iface = mctpd.system.interfaces[0]
        bo = mctpd.network.endpoints[0]
        ep = await mctpd_mctp_iface_endpoint_obj(dbus, iface)

        await ep.set_bus_owner(bo.lladdr)
        assert iface.lladdr in bo.discovered_devices

        bo.discovered_devices.clear()
        assert iface.lladdr not in bo.discovered_devices

        # set a different bus-owner address
        bo.lladdr = bytes([self.BO_PID[0] + 1]) + self.BO_PID[1:]

        await ep.set_bus_owner(bo.lladdr)
        assert iface.lladdr in bo.discovered_devices

    async def test_bus_owner_set_discover_endpoint_constant(self, dbus, mctpd):
        """Setting the same BusOwner does not trigger discovery."""
        iface = mctpd.system.interfaces[0]
        bo = mctpd.network.endpoints[0]
        ep = await mctpd_mctp_iface_endpoint_obj(dbus, iface)

        await ep.set_bus_owner(bo.lladdr)
        assert iface.lladdr in bo.discovered_devices

        # clear discovered, the set_bus_owner should not cause a discovery
        bo.discovered_devices.clear()
        await ep.set_bus_owner(bo.lladdr)
        assert iface.lladdr not in bo.discovered_devices


class TestDiscoveryNotifyRoleSet(DiscoveryNotifyFixtures):
    @pytest.fixture
    def config(self):
        return 'role = "unknown"'

    async def test_role_and_bus_owner_discover_endpoint(self, dbus, mctpd):
        """Setting Endpoint role and BusOwner lets the bus owner discover us."""
        iface = mctpd.system.interfaces[0]
        bo = mctpd.network.endpoints[0]
        interface = await mctpd_mctp_iface_control_obj(dbus, iface)

        await interface.set_role("Endpoint")
        ep = await mctpd_mctp_iface_endpoint_obj(dbus, iface)
        await ep.set_bus_owner(bo.lladdr)
        assert iface.lladdr in bo.discovered_devices


class TestDiscoveryNotifyUnsupportedBinding(DiscoveryNotifyFixtures):
    @pytest.fixture
    async def iface(self):
        return System.Interface(
            "mctp0", 1, 1, bytes([0x1D]), 68, 254, True, PhysicalBinding.SMBUS
        )

    async def test_unsupported_binding_does_not_discover_endpoint(
        self, dbus, mctpd
    ):
        iface = mctpd.system.interfaces[0]
        bo = mctpd.network.endpoints[0]
        ep = await mctpd_mctp_iface_endpoint_obj(dbus, iface)

        await ep.set_bus_owner(bo.lladdr)
        assert bo.discovered_devices == set()
