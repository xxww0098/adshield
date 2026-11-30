//! `adshield-netext-ffi`: macOS `NETransparentProxyProvider` Rust staticlib core.
//!
//! Physically separated from mobile `adshield-ffi` so iOS/Android builds remain slim while
//! macOS System Extension links a single unified Rust library containing:
//! - Three-Gate lock-free [`FlowGate`] & per-datagram UDP router
//! - Container-safe immutable `mmap` [`SnapshotContainer`] (zero `SIGBUS`/TOCTOU, boots without UI)
//! - Live [`ReconfigStateMachine`] (zero-drop rule hot-swap vs UDP-epoch NE reconfig)
//! - Two-leg `quinn` + `h3` HTTP/3 MITM sharing `adshield-proxy`'s 10-stage [`adshield_proxy::filters::FilterPipeline`]
//! - Panic-safe C-ABI boundary for Swift `NETransparentProxyProvider`

pub mod c_abi;
pub mod flow_gate;
pub mod h3_mitm;
pub mod reconfig;
pub mod snapshot_container;

pub use crate::{
    c_abi::{NetExtEngine, TCP_FLOW_BRIDGE_WINDOW_BYTES, UdpBridgeOutcome},
    flow_gate::{
        FlowAppMeta, FlowGate, FlowGateDecision, FlowTarget, UdpDatagramAction,
        parse_endpoint_target,
    },
    h3_mitm::{
        ChannelUdpSocket, H3MitmError, VirtualUdpClientReader, VirtualUdpClientWriter,
        VirtualUdpPeerHandle, run_h3_mitm_session, upstream_quic_bind_addr,
    },
    reconfig::{ReconfigPlan, ReconfigState, ReconfigStateMachine},
    snapshot_container::{ContainerError, SnapshotContainer},
};
