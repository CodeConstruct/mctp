# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Added

1. The `mctp-client` utility now has a type definition for PCIe management
   interface (PCIe-MI, MCTP message type 9).

2. When in endpoint mode, `mctpd` will send Discovery Notify messages to the
   bus owner, when required by the link type. In some cases this requires
   `mctpd` to be informed of the bus owner's physical address, so a new
   dbus interface for the endpoint role has been added (`Endpoint1`),
   containing a writable `BusOwner` property.

3. `mctp-client` now allows sending to a specific physical address, using new
   `iface <interface-name>` and `lladdr <lladdr>` arguments.

### Fixes

1. When bridge-downstream endpoints, added via LearnEndpoint, are removed,
   fix an issue where stale dbus objects may remain.

2. The mctpd.md document now specifies the `CAP_NET_RAW` requirement.

3. The example dbus policy configuration had an error in the allow-rule
   for the org.freedesktop.DBus.Properties interface, which would have
   made properties inaccessible. This has been fixed.

### Changed

1. `mctp-client` now sets a timeout for receiving a reply to a transmitted
   message. This timeout defaults to 1 second, and is controllable through a
   new (optional) `--timeout` argument. The previous behaviour (of no timeout)
   can be invoked with `--timeout=0`.

## [2.7] - 2026-09-18

### Added

1. `mctp-client` binary now handles the `cxl-cci` MCTP message type

2. The meson build infrastructure now provides install tags for separate
   installation of utils, mctpd, and debug tools (with the debug tools now being
   installable). This is all controlable through the `meson install --tags`
   facility.

   To support this, the minimum meson version has been bumped to 0.60,
   previously 0.59.

   A default `meson install` (with no tags specified) will now install all
   install targets. Previously, the debug utils and `mctp-client` were not
   included.

3. CI now includes a musl (Alpine Linux) build, to catch portability issues
   before they affect the meta-openembedded bump process.

### Fixes

1. In v2.6. we lost the peer initial MTU sematics, which gave us a safe minimum
   MTU on peer routes when peers were added. This is now fixed - peer routes
   will have an MTU set to the link-reported minimum, as introduced in v2.1.

2. `mctpd` now better handles a specific quirk with endpoints that return a
   different EID than the one that had been set; we no longer omit conditional
   dbus properties that were missed due to the unpublish/publish cycle.

   Support for these endpoints is not always guaranteed; this Set Endpoint
   ID behaviour is a spec violation.

3. A couple of compile-time fixes for building against older kernel header
   versions, and 32-bit arm.

4. The mctpd.service definition now includes `CAP_NET_RAW`, required when
   running mctpd as non-root.

## [2.6] - 2026-07-21

### Added

1. `mctpd` now queries endpoints for their vendor-defined message support,
   and publishes as the newly-specced `VendorDefinedMessageTypes` dbus property.

2. `mctp`'s verbose mode will now decode `IFLA_MCTP` attributes in netlink
   message data

3. `mctpd` now supports configuration on individual links, without having
   to perform dbus property updates. Links may be matched on physical transport
   binding type, or by sysfs paths, allowing individual interface roles to be
   specified by the configuration file.

4. `mctpd` now allows static bridge peer assignments through the new
   `AssignBridgeStatic` dbus method.

### Fixes

1. mctpd's interface objects now expose the BusOwner1 interface when set
   as a BusOwner via the Role property

2. `mctpd`'s responses to an unsupported Endpoint Discovery message were
   invalid, having a zeroed control message header. These are now properly
   populated

3. `mctpd` will no longer (incorrectly) reject SetupEndpoint / AssignEndpoint
   calls for endpoints that do not implement the optional Get Endpoint UUID
   and Get Vendor Defined Message Support commands.

### Changed

1. `mctpd`'s `mode` configuration (setting bus owner vs. endpoint roles) is
   now called `role`. Configuration parsing will still allow the `mode` setting,
   but this will be deprecated in a later release.

2. `mctpd`'s command submission logic has been reworked, allowing us to
   re-use outgoing control protocol instance IDs (IIDs) when we re-send
   commands. More instances of commands now have retry logic too.

3. When running in endpoint mode, `mctpd` will now issue responses to incoming
   Set Endpoint ID commands before performing enumeration on the (bus-owner)
   peer.

4. `mctpd` now requires remote endpoints to implement the Get Message Type
   Support command, as it is mandatory according to DSP0236. Peers not
   implementing this will not be published, as enumeration will fail.

5. `mctp`'s command-line help is now more complete, and consistent in its usage
   of metavariables.

6. `mctpd` is now capable of running as a non-root user, with two extra
   capabilities: `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE`, which is now
   reflected in the example dbus & systemd configuration. If libcap is
   available, `mctpd` will drop the `BIND_SERVICE` capability after establishing
   its MCTP control socket.

## [2.5] - 2026-02-17

### Added

1. `mctpd` now implements the Get Vendor Defined Message Support control
   protocol command, and allows registration of vendor-defined message types via
   dbus.

2. `mctpd` will now retry endpoint query commands (Get Message Type Support and
   Get Endpoint UUID) on initial endpoint enumeration.

3. `mctpd` can now poll for the presence of bridged endpoints once a bridge has
   been discovered and enumerated. Polling is implemented using a Get Endpoint
   ID command, at an interval configurable through the `endpoint_poll_ms`
   configuration parameter within the bus-owner section. A value of `0` (the
   default) will disable polling.

   Once a bridged endpoint has been discovered, the endpoint will be enumerated,
   published on dbus, and polling will cease.

### Changed

1. `mctpd`'s `RegisterTypeSupport` dbus method will no longer allow the
   VDM messaging types (0x7e and 0x7f) to be registered, as these do not
   make sense without a corresponding VDM type registration.

   Registering a VDM type will automatically include the corresponding VDM type
   in the Get Message Type Support response.

## [2.4] - 2025-10-28

### Fixed

1. Fixed `mctp-bench` compile on musl libc

## [2.3] - 2025-10-22

### Fixed

1. mctpd: fixed an issue where endpoints may persist when their dependent
   interface is deleted

2. Header compatibility fixes for environments without a recent linux/mctp.h

3. Fixed a potential array overrun when dumping netlink change events

### Added

1. `mctp-bench` now supports a "request receive" mode, where
   `mctp-bench recv eid <...>` sends a command to start the benchmark session.

2. `mctpd` now supports a bus-owner configuration section

3. Added documentation for `mctpd.conf` settings

4. `mctpd`'s dynamic EID range is now configurable

5. When in endpoint mode, `mctpd` now handles to Set Endpoint ID messages,
   assigning an EID to local interfaces.

6. `mctpd` now handles downstream MCTP bridges, which may request an EID
   pool from their Set Endpoint ID response. It will attempt an EID allocation
   from the dynamic range, and pass this to the bridge using a subsequent
   Allocate Endpoint IDs command.

7. In endpoint mode, `mctpd` now supports the discovery process (Prepare
   for Endpoint Discovery -> Endpoint Discovery), where permitted by transport
   type.

8. `mctpd` now has a facility for applications to register support for MCTP
   message types. Those types are reported in `mctpd`'s responses to
   Get Message Type Support and Get MCTP Version support commands.

9. `mctpd`'s Network1.LearnEndpoint method will now check for endpoint
   presence before publishing an endpoint.

## [2.2] - 2025-07-28

### Fixed

1. Fixed an issue where peer pointers are kept over a potential realloc()

2. Netlink handling now handles interface deletion correctly; we no longer
   lose sync with the internal linkmap

3. When operating as a responder, mctpd now uses the correct instance id (IID)
   in the control protocol header

4. `mctpd` now correctly handles error responses that contain only the CC,
   as permitted by the spec

5. Ensure that `mctpd` error response data is initialised

### Added

1. New debug tool, `mctp-bench`, for sending and receiving a stream of MCTP
   messages between two processes.

2. mctpd: Add `au.com.codeconstruct.MCTP.Network1` interface, including
    - a `LocalEIDs` property, representing the local EIDs assigned on this
      network
    - a `LearnEndpoint` method, for enumerating endpoints that already have an
      address assigned, and are routable

3. tests: the fake mctp environment can now be run standalone, allowing
   experimentation with different system and network configurations

4. mctpd: Add a `NetworkId` property to the
   `au.com.codecontruct.MCTP.Interface1` interface, allowing link-to-network
   lookups

5. mctpd: Better handling of strange cases of Set Endpoint ID responses,
   where the reported endpoint EID may either be different from expected,
   or invalid

6. New debug/test tool, `mctp-bench`, for performing basic requests to MCTP
   endpoints, and printing their responses

7. `mctp` now supports gateway routes

8. `mctp` route can add & delete range routes, using a <min>-<max> range format

9. In-tree tests now include coverage for the `mctp` utility

10. `mctpd` now handles interface name changes, updating dbus objects to
    reflect new interface names.

### Changed

1. tests are now run with address sanitizer enabled (-fsanitize=address)

2. `mctp neigh` hardware address formatting is improved.

3. `mctp-bench` now reports at 2-second intervals rather than 10.

### Removed

1. mctpd: Test mode (`-N`) has been removed, as we have a more comprehensive
   test environment with the python mctpd wrapper code.

   To run using the wrapper:

       (cd obj; python3 ../tests/mctpd/__init__.py)

3. mctp-bench, mctp-req, mctp-echo: Message format has changed to use a
   vendor-defined message type, rather than MCTP type 1.

## [2.1] - 2024-12-16

### Fixed

1. Fixed build on musl; we were relying on an implicit definition for `AF_MCTP`

2. Fixed some header includes where we were previously assuming a glibc layout

3. Fixed incorrect setup of peer message type data, where peer endpoints would
   report no types supported over dbus.

4. Interface objects (MCTP.Interface1) are now under au.com.codeconstruct
   prefix, to be consistent with the other interface names.

### Changed

1. We now enforce IID checks on MCTP control protocol responses; this
   prevents odd behaviour from delayed or invalid responses.

2. In mctpd the initial route MTU for an endpoint is now set to the minimum MTU
   of the interface. This allows better compatibility with devices that 
   have a low initial allowed packet size and require application negotiation
   to increase that packet size. Previously the initial MTU was left as the
   interface default (normally the maximum MTU).
   The .SetMTU method can be used to set the endpoint route MTU.

3. Hardware address formatting has been improved in cases where the address
   size is something other than a 1-byte value.

## [2.0] - 2024-09-19

### Added

1. mctpd: Add support for endpoint recovery
2. mctpd: Allow recovery of devices reporting a nil UUID for development
3. mctpd: Allow configuring .Connectivity as writable for development
4. mctpd: Add AssignEndpointStatic for static EID allocations
5. mctpd: New test infrastructure for control procotol messaging to mctpd
6. mctpd: Add a configuration file facility, defaulting to /etc/mctpd.conf.
7. mctpd: Add mctp/interfaces/<name> D-Bus object

### Changed

1. dbus interface: the NetworkID field is now a `u` rather than an `i`, to
   match OpenBMC's MCTP endpoint specification

2. Use Github Actions for CI

   Note that this bumps the meson requirement from >=0.47.0 to >=0.59.0. The
   bump allows us to exploit some features helpful for chaining the solution
   together.

3. The `tests` option has changed type from `feature` to `boolean`. Tests are
   enabled by default.

4. The dbus interface has undergone a major rework, using standard prefixes
   and version interface, bus owner and entry-point object names. See
   docs/mctpd.md for full details on the new interface.

5. In line with the above, bus-owner related dbus methods (SetupEndpoint and
   friends) now exist on the MCTP interface objects, and only when those
   interface objects have the bus owner role. Because those methods are
   now associated with the interface object, they no longer take the
   interface name as their first argument.

### Fixed

1. mctpd: EID assignments now work in the case where a new endpoint has a
   pre-configured EID that would conflict with other (already enumerated)
   endpoints. The new endpoint will get a non-conflicting address assigned.

2. mctpd: fix incorrect error detection on control socket reads

## [1.1] - 2023-04-13
