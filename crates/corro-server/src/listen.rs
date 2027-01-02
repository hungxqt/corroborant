//! Sole module in `corro-server` permitted to bind a `TcpListener` (INV-3, xtask lint-sources).

use std::io;
use tokio::net::TcpListener;

/// Type alias for a bound listener exposed to server transports so socket types
/// stay confined to `listen.rs`.
pub type BoundListener = TcpListener;

/// Binds a TCP listener to `addr`.
pub async fn bind(addr: &str) -> io::Result<BoundListener> {
    TcpListener::bind(addr).await
}

/// Converts a bound listener into an incoming stream for gRPC servers.
pub fn into_incoming(listener: BoundListener) -> tokio_stream::wrappers::TcpListenerStream {
    tokio_stream::wrappers::TcpListenerStream::new(listener)
}
