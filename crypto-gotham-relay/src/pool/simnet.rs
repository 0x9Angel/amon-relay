// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::collections::HashMap;
use std::io::IoSliceMut;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, UdpPoller};
use tokio::sync::mpsc;

use crate::transport::{mixnet_client_config, server_config, server_transport};

type Arrivals = mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Datagram {
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub len: usize,
}

#[derive(Debug, Default)]
struct Wires {
    hosts: HashMap<SocketAddr, mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>>,
    carried: Vec<Datagram>,
    ephemeral: u16,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SimNet {
    wires: Arc<Mutex<Wires>>,
}

impl SimNet {
    pub(crate) fn new() -> Self {
        crate::init_crypto();
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Wires> {
        self.wires.lock().unwrap()
    }

    fn plug(&self, addr: SocketAddr) -> Arc<SimSocket> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.lock().hosts.insert(addr, tx);
        Arc::new(SimSocket {
            net: self.clone(),
            addr,
            arrivals: Mutex::new(rx),
        })
    }

    pub(crate) fn listen(&self, addr: SocketAddr) -> Endpoint {
        Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_config(server_transport()).unwrap()),
            self.plug(addr),
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap()
    }

    pub(crate) fn dial_from(&self, ip: IpAddr) -> Endpoint {
        let port = {
            let mut wires = self.lock();
            wires.ephemeral += 1;
            40_000 + wires.ephemeral
        };
        let mut endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            self.plug(SocketAddr::new(ip, port)),
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        endpoint.set_default_client_config(mixnet_client_config().unwrap());
        endpoint
    }

    pub(crate) fn dialled_from(&self, ip: IpAddr) -> std::collections::BTreeSet<SocketAddr> {
        self.lock()
            .carried
            .iter()
            .filter(|d| d.from.ip() == ip && d.from.port() > 40_000)
            .map(|d| d.to)
            .collect()
    }
}

#[derive(Debug)]
struct SimSocket {
    net: SimNet,
    addr: SocketAddr,
    arrivals: Mutex<Arrivals>,
}

#[derive(Debug)]
struct AlwaysWritable;

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for SimSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &Transmit) -> std::io::Result<()> {
        let mut wires = self.net.lock();
        wires.carried.push(Datagram {
            from: self.addr,
            to: transmit.destination,
            len: transmit.contents.len(),
        });
        if let Some(host) = wires.hosts.get(&transmit.destination) {
            let _ = host.send((self.addr, transmit.contents.to_vec()));
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let arrived = self.arrivals.lock().unwrap().poll_recv(cx);
        let Poll::Ready(Some((from, bytes))) = arrived else {
            return Poll::Pending;
        };
        bufs[0][..bytes.len()].copy_from_slice(&bytes);
        meta[0] = RecvMeta {
            addr: from,
            len: bytes.len(),
            stride: bytes.len(),
            ecn: None,
            dst_ip: Some(self.addr.ip()),
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.addr)
    }
}
