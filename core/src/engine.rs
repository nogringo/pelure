use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail};
use arti_client::config::TorClientConfigBuilder;
use arti_client::{DataStream, DormantMode, ErrorKind, HasKind, IsolationToken, StreamPrefs, TorClient};
use tor_rtcompat::PreferredRuntime;

use crate::dns::{self, Query};

const DNS_TTL: u32 = 60;
const MAX_ATTEMPTS: usize = 3;

pub struct Engine {
    client: Arc<TorClient<PreferredRuntime>>,
    isolation: Mutex<HashMap<String, [IsolationToken; MAX_ATTEMPTS]>>,
    streams: Mutex<HashMap<String, usize>>,
    onions: Mutex<OnionMap>,
    recovered: AtomicUsize,
    failed: AtomicUsize,
}

impl Engine {
    /// Must be called from within a tokio runtime.
    pub fn new(state_dir: &str, cache_dir: &str) -> Result<Arc<Engine>> {
        let mut config = TorClientConfigBuilder::from_directories(state_dir, cache_dir);
        config.address_filter().allow_onion_addrs(true);
        // Spare and timing-test circuits belong to no app, so Arti could move an app onto one
        // and change its exit IP. Build neither.
        config.preemptive_circuits().disable_at_threshold(0);
        config.override_net_params().insert("cbtmaxopencircs".into(), 0);
        let client = TorClient::with_runtime(PreferredRuntime::current()?)
            .config(config.build()?)
            .create_unbootstrapped()?;
        Ok(Arc::new(Engine {
            client,
            isolation: Default::default(),
            streams: Default::default(),
            onions: Default::default(),
            recovered: Default::default(),
            failed: Default::default(),
        }))
    }

    pub fn sleep(&self) {
        self.isolation.lock().unwrap().clear();
        self.client.set_dormant(DormantMode::Soft);
    }

    pub async fn bootstrap(&self) -> Result<()> {
        self.client.set_dormant(DormantMode::Normal);
        Ok(self.client.bootstrap().await?)
    }

    pub fn status(&self) -> serde_json::Value {
        let status = self.client.bootstrap_status();
        serde_json::json!({
            "progress": status.as_frac(),
            "ready": status.ready_for_traffic(),
            "blocked": status.blocked().map(|b| b.to_string()),
            "streams": *self.streams.lock().unwrap(),
            "recovered": self.recovered.load(Ordering::Relaxed),
            "failed": self.failed.load(Ordering::Relaxed),
        })
    }

    pub fn new_circuit(&self, app: &str) {
        self.isolation.lock().unwrap().remove(app);
    }

    /// Each attempt has its own circuit, reused by the app's later retries: a failing site does
    /// not change the exit IP the app uses everywhere else.
    fn prefs(&self, app: &str, attempt: usize) -> StreamPrefs {
        let tokens = *self
            .isolation
            .lock()
            .unwrap()
            .entry(app.to_owned())
            .or_insert_with(|| std::array::from_fn(|_| IsolationToken::new()));
        let mut prefs = StreamPrefs::new();
        prefs.set_isolation(tokens[attempt]);
        prefs
    }

    async fn with_retries<T, F>(&self, app: &str, attempt_with: impl Fn(StreamPrefs) -> F) -> arti_client::Result<T>
    where
        F: Future<Output = arti_client::Result<T>>,
    {
        let mut attempt = 0;
        loop {
            let result = attempt_with(self.prefs(app, attempt)).await;
            attempt += 1;
            match &result {
                Ok(_) if attempt > 1 => self.recovered.fetch_add(1, Ordering::Relaxed),
                Err(e) if attempt < MAX_ATTEMPTS && another_exit_may_help(e.kind()) => continue,
                Err(_) => self.failed.fetch_add(1, Ordering::Relaxed),
                Ok(_) => 0,
            };
            return result;
        }
    }

    pub async fn connect(self: &Arc<Self>, app: &str, host: &str, port: u16) -> Result<(DataStream, StreamGuard)> {
        let guard = StreamGuard::new(self.clone(), app);
        let target = match host.parse::<Ipv4Addr>() {
            Ok(ip) if OnionMap::contains(ip) => {
                self.onions.lock().unwrap().host(ip).context("unknown onion address")?
            }
            _ => host.to_owned(),
        };
        let target = &target;
        let stream = self
            .with_retries(app, |prefs| async move {
                self.client.connect_with_prefs((target.as_str(), port), &prefs).await
            })
            .await
            .map_err(|e| anyhow!("{:?}", e.kind()))?;
        Ok((stream, guard))
    }

    pub async fn answer_dns(&self, app: &str, packet: &[u8]) -> Result<Vec<u8>> {
        let Some(query) = Query::parse(packet) else {
            bail!("malformed DNS query");
        };
        if !query.wants_ipv4() {
            return Ok(query.reply(dns::NOERROR, &[], 0));
        }
        if query.name.ends_with(".onion") {
            let ip = self.onions.lock().unwrap().address(&query.name);
            return Ok(match ip {
                Some(ip) => query.reply(dns::NOERROR, &[ip], DNS_TTL),
                None => query.reply(dns::SERVFAIL, &[], 0),
            });
        }
        let name = &query.name;
        let resolved = self
            .with_retries(app, |prefs| async move { self.client.resolve_with_prefs(name, &prefs).await })
            .await;
        Ok(match resolved {
            Ok(addrs) => {
                let v4: Vec<Ipv4Addr> = addrs
                    .into_iter()
                    .filter_map(|a| match a {
                        IpAddr::V4(a) => Some(a),
                        IpAddr::V6(_) => None,
                    })
                    .collect();
                query.reply(dns::NOERROR, &v4, DNS_TTL)
            }
            Err(e) if e.kind() == ErrorKind::RemoteHostNotFound => query.reply(dns::NXDOMAIN, &[], 0),
            Err(_) => query.reply(dns::SERVFAIL, &[], 0),
        })
    }
}

/// False when the answer comes from the destination itself, such as a refused connection.
fn another_exit_may_help(kind: ErrorKind) -> bool {
    use ErrorKind::*;
    matches!(
        kind,
        RemoteNetworkTimeout
            | ExitTimeout
            | ExitPolicyRejected
            | RemoteHostResolutionFailed
            | RemoteNetworkFailed
            | RemoteStreamError
            | RemoteStreamReset
            | RemoteStreamClosed
            | CircuitCollapse
            | CircuitRefused
            | RelayTooBusy
            | TorNetworkTimeout
            | TransientFailure
    )
}

/// Counts a stream against its app for as long as it lives.
pub struct StreamGuard {
    engine: Arc<Engine>,
    app: String,
}

impl StreamGuard {
    fn new(engine: Arc<Engine>, app: &str) -> Self {
        *engine.streams.lock().unwrap().entry(app.to_owned()).or_default() += 1;
        StreamGuard { engine, app: app.to_owned() }
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        let mut streams = self.engine.streams.lock().unwrap();
        if let Some(count) = streams.get_mut(&self.app) {
            *count -= 1;
            if *count == 0 {
                streams.remove(&self.app);
            }
        }
    }
}

/// Stands in for .onion names, which have no IP address, with addresses from
/// the RFC 2544 benchmarking range (198.18.0.0/16).
#[derive(Default)]
struct OnionMap {
    hosts: Vec<String>,
}

impl OnionMap {
    fn contains(ip: Ipv4Addr) -> bool {
        ip.octets()[..2] == [198, 18]
    }

    fn address(&mut self, host: &str) -> Option<Ipv4Addr> {
        let index = match self.hosts.iter().position(|h| h == host) {
            Some(index) => index,
            None => {
                self.hosts.push(host.to_owned());
                self.hosts.len() - 1
            }
        };
        let [hi, lo] = u16::try_from(index + 1).ok()?.to_be_bytes();
        Some(Ipv4Addr::new(198, 18, hi, lo))
    }

    fn host(&self, ip: Ipv4Addr) -> Option<String> {
        let [_, _, hi, lo] = ip.octets();
        let index = (u16::from_be_bytes([hi, lo]) as usize).checked_sub(1)?;
        self.hosts.get(index).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onion_addresses_round_trip() {
        let mut map = OnionMap::default();
        let a = map.address("a.onion").unwrap();
        let b = map.address("b.onion").unwrap();
        assert_ne!(a, b);
        assert_eq!(map.address("a.onion"), Some(a));
        assert_eq!(map.host(b).as_deref(), Some("b.onion"));
        assert_eq!(map.host(Ipv4Addr::new(198, 18, 0, 0)), None);
        assert_eq!(map.host(Ipv4Addr::new(198, 18, 9, 9)), None);
    }
}
