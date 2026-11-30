//! The standalone iOS application links the Apple framework bridge directly.
use nsh_core::{JsonValue, host_channel::HostError};
use std::{
    ffi::{CStr, CString, c_char, c_void},
    sync::LazyLock,
};
use tokio::sync::{oneshot, watch};

type Reply = Result<JsonValue, HostError>;
static STATUS: LazyLock<watch::Sender<Option<(u64, u8)>>> =
    LazyLock::new(|| watch::channel(None).0);

unsafe extern "C" {
    fn adshield_ios_dispatch(
        name: *const c_char,
        data: *const c_char,
        context: *mut c_void,
        reply: extern "C" fn(*mut c_void, *const c_char, bool),
    );
}

#[unsafe(no_mangle)]
extern "C" fn adshield_ios_vpn_status(request: u64, status: u8) {
    STATUS.send_replace(Some((request, status)));
}

pub(crate) fn subscribe() -> watch::Receiver<Option<(u64, u8)>> {
    STATUS.subscribe()
}

extern "C" fn reply(context: *mut c_void, value: *const c_char, failed: bool) {
    // SAFETY: Swift supplies a valid string until this callback returns.
    let value = unsafe { CStr::from_ptr(value) }.to_string_lossy();
    let result = if failed {
        Err(HostError::Failed(value.into_owned()))
    } else {
        serde_json::from_str(&value).map_err(|e| HostError::Failed(e.to_string()))
    };
    if context.is_null() {
        if let Err(e) = result {
            tracing::warn!(error = %e, "iOS host update failed");
        }
    } else {
        // SAFETY: Swift completes each call exactly once. The sender outlives cancellation.
        let tx = unsafe { Box::from_raw(context.cast::<oneshot::Sender<Reply>>()) };
        let _ = tx.send(result);
    }
}

fn dispatch(name: &str, args: JsonValue, context: *mut c_void) {
    let name = CString::new(name).expect("static host method name");
    let data = CString::new(args.to_string()).expect("JSON escapes NUL");
    // SAFETY: Swift copies both strings before returning and passes context only to reply.
    unsafe { adshield_ios_dispatch(name.as_ptr(), data.as_ptr(), context, reply) };
}

pub(crate) async fn host_call(name: &str, args: JsonValue) -> Reply {
    let (tx, rx) = oneshot::channel();
    dispatch(name, args, Box::into_raw(Box::new(tx)).cast());
    rx.await.map_err(|_| HostError::Unavailable)?
}

pub(crate) fn host_post(name: &str, args: JsonValue) {
    dispatch(name, args, std::ptr::null_mut());
}
