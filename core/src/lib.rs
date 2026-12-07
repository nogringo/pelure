mod dns;
mod engine;

use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::{Arc, LazyLock, Mutex};

use arti_client::{DataReader, DataStream, DataWriter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;

use engine::{Engine, StreamGuard};

const READ_SIZE: usize = 64 * 1024;

static RUNTIME: LazyLock<Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
});
static STATE: Mutex<State> = Mutex::new(State { engine: None, cancel: None });

struct State {
    // Outlives tc_stop: reopening Arti's state directory right away would race with its lock file.
    engine: Option<Arc<Engine>>,
    cancel: Option<CancellationToken>,
}

pub struct TcStream {
    reader: tokio::sync::Mutex<DataReader>,
    writer: tokio::sync::Mutex<DataWriter>,
    cancel: CancellationToken,
    _guard: StreamGuard,
}

#[derive(Clone, Copy)]
struct Ctx(*mut c_void);
// The caller promises its context can be handed to another thread.
unsafe impl Send for Ctx {}

impl Ctx {
    fn get(self) -> *mut c_void {
        self.0
    }
}

type ErrorCb = extern "C" fn(ctx: *mut c_void, error: *const c_char);
type ConnectCb = extern "C" fn(ctx: *mut c_void, stream: *const TcStream, error: *const c_char);
type DataCb = extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize, error: *const c_char);

fn c_string(s: impl ToString) -> CString {
    CString::new(s.to_string().replace('\0', "")).unwrap_or_default()
}

unsafe fn string(ptr: *const c_char) -> String {
    unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned()
}

fn running() -> Option<(Arc<Engine>, CancellationToken)> {
    let state = STATE.lock().unwrap();
    Some((state.engine.clone()?, state.cancel.as_ref()?.child_token()))
}

/// Starts the engine and its bootstrap. Returns null, or an error to release with `tc_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tc_start(state_dir: *const c_char, cache_dir: *const c_char) -> *mut c_char {
    let (state_dir, cache_dir) = unsafe { (string(state_dir), string(cache_dir)) };
    let mut state = STATE.lock().unwrap();
    if state.cancel.is_some() {
        return std::ptr::null_mut();
    }
    let _already_installed = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let _enter = RUNTIME.enter();
    let engine = match &state.engine {
        Some(engine) => engine.clone(),
        None => match Engine::new(&state_dir, &cache_dir) {
            Ok(engine) => engine,
            Err(e) => return c_string(format!("{e:#}")).into_raw(),
        },
    };
    let cancel = CancellationToken::new();
    state.engine = Some(engine.clone());
    state.cancel = Some(cancel.clone());
    RUNTIME.spawn(cancel.run_until_cancelled_owned(async move {
        while engine.bootstrap().await.is_err() {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    }));
    std::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "C" fn tc_stop() {
    let mut state = STATE.lock().unwrap();
    if let Some(cancel) = state.cancel.take() {
        cancel.cancel();
    }
    if let Some(engine) = &state.engine {
        engine.sleep();
    }
}

/// Returns a JSON object to release with `tc_string_free`, or null when stopped.
#[unsafe(no_mangle)]
pub extern "C" fn tc_status() -> *mut c_char {
    match running() {
        Some((engine, _)) => c_string(engine.status()).into_raw(),
        None => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tc_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(unsafe { CString::from_raw(s) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tc_new_circuit(app: *const c_char) {
    let app = unsafe { string(app) };
    if let Some((engine, _)) = running() {
        engine.new_circuit(&app);
    }
}

/// Calls back exactly once, with either a stream to release with `tc_stream_free` or an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tc_connect(
    app: *const c_char,
    host: *const c_char,
    port: u16,
    ctx: *mut c_void,
    cb: ConnectCb,
) {
    let (app, host, ctx) = unsafe { (string(app), string(host), Ctx(ctx)) };
    let running = running();
    RUNTIME.spawn(async move {
        let result = match running {
            None => Err(anyhow::anyhow!("Tor is stopped")),
            Some((engine, cancel)) => cancel
                .run_until_cancelled(engine.connect(&app, &host, port))
                .await
                .unwrap_or_else(|| Err(anyhow::anyhow!("Tor is stopped")))
                .map(|(stream, guard)| TcStream::new(stream, cancel, guard)),
        };
        match result {
            Ok(stream) => cb(ctx.get(), Arc::into_raw(Arc::new(stream)), std::ptr::null()),
            Err(e) => cb(ctx.get(), std::ptr::null(), c_string(format!("{e:#}")).as_ptr()),
        }
    });
}

impl TcStream {
    fn new(stream: DataStream, cancel: CancellationToken, guard: StreamGuard) -> Self {
        let (reader, writer) = stream.split();
        TcStream {
            reader: tokio::sync::Mutex::new(reader),
            writer: tokio::sync::Mutex::new(writer),
            cancel,
            _guard: guard,
        }
    }
}

unsafe fn retained(stream: *const TcStream) -> Arc<TcStream> {
    unsafe {
        Arc::increment_strong_count(stream);
        Arc::from_raw(stream)
    }
}

/// Calls back once. `len` 0 without error means end of stream. `data` is only valid during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tc_stream_read(stream: *const TcStream, ctx: *mut c_void, cb: DataCb) {
    let (stream, ctx) = unsafe { (retained(stream), Ctx(ctx)) };
    RUNTIME.spawn(async move {
        let mut buf = vec![0; READ_SIZE];
        let read = async { stream.reader.lock().await.read(&mut buf).await };
        match stream.cancel.run_until_cancelled(read).await {
            Some(Ok(n)) => cb(ctx.get(), buf.as_ptr(), n, std::ptr::null()),
            Some(Err(e)) => cb(ctx.get(), std::ptr::null(), 0, c_string(e).as_ptr()),
            None => cb(ctx.get(), std::ptr::null(), 0, c"closed".as_ptr()),
        }
    });
}

/// Copies `data` before returning and calls back once it is flushed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tc_stream_write(
    stream: *const TcStream,
    data: *const u8,
    len: usize,
    ctx: *mut c_void,
    cb: ErrorCb,
) {
    let (stream, ctx) = unsafe { (retained(stream), Ctx(ctx)) };
    let data = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
    RUNTIME.spawn(async move {
        let write = async {
            let mut writer = stream.writer.lock().await;
            writer.write_all(&data).await?;
            writer.flush().await
        };
        match stream.cancel.run_until_cancelled(write).await {
            Some(Ok(())) => cb(ctx.get(), std::ptr::null()),
            Some(Err(e)) => cb(ctx.get(), c_string(e).as_ptr()),
            None => cb(ctx.get(), c"closed".as_ptr()),
        }
    });
}

/// Ends the stream in both directions: Tor has no half-close.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tc_stream_close(stream: *const TcStream) {
    unsafe { &*stream }.cancel.cancel();
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tc_stream_free(stream: *const TcStream) {
    let _enter = RUNTIME.enter();
    drop(unsafe { Arc::from_raw(stream) });
}

/// Answers a raw DNS query through Tor. `data` is only valid during the callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tc_dns(
    app: *const c_char,
    query: *const u8,
    len: usize,
    ctx: *mut c_void,
    cb: DataCb,
) {
    let (app, ctx) = unsafe { (string(app), Ctx(ctx)) };
    let query = unsafe { std::slice::from_raw_parts(query, len) }.to_vec();
    let running = running();
    RUNTIME.spawn(async move {
        let result = match running {
            None => Err(anyhow::anyhow!("Tor is stopped")),
            Some((engine, cancel)) => cancel
                .run_until_cancelled(engine.answer_dns(&app, &query))
                .await
                .unwrap_or_else(|| Err(anyhow::anyhow!("Tor is stopped"))),
        };
        match result {
            Ok(reply) => cb(ctx.get(), reply.as_ptr(), reply.len(), std::ptr::null()),
            Err(e) => cb(ctx.get(), std::ptr::null(), 0, c_string(format!("{e:#}")).as_ptr()),
        }
    });
}
