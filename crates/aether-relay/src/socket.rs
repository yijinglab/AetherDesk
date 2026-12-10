use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpSocket, TcpStream};

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")
))]
mod linux_sock {
    use core::ffi::{c_int, c_void};
    use std::os::fd::AsRawFd;
    use tokio::net::TcpStream;

    const SOL_SOCKET: c_int = 1;
    const SO_SNDBUF: c_int = 7;
    const SO_RCVBUF: c_int = 8;
    const SO_KEEPALIVE: c_int = 9;
    const SO_BUSY_POLL: c_int = 46;

    const IPPROTO_IP: c_int = 0;
    const IP_TOS: c_int = 1;
    const DSCP_EF_TOS: c_int = 0xB8;

    const IPPROTO_TCP: c_int = 6;
    const TCP_KEEPIDLE: c_int = 4;
    const TCP_KEEPINTVL: c_int = 5;
    const TCP_KEEPCNT: c_int = 6;
    const TCP_QUICKACK: c_int = 12;
    const TCP_NOTSENT_LOWAT: c_int = 25;

    const IPPROTO_IPV6: c_int = 41;
    const IPV6_V6ONLY: c_int = 26;

    extern "C" {
        fn setsockopt(
            sockfd: c_int,
            level: c_int,
            optname: c_int,
            optval: *const c_void,
            optlen: u32,
        ) -> c_int;
    }

    #[inline]
    fn set_int_opt(fd: c_int, level: c_int, optname: c_int, val: c_int) {
        unsafe {
            let _ = setsockopt(
                fd,
                level,
                optname,
                (&val as *const c_int).cast::<c_void>(),
                std::mem::size_of::<c_int>() as u32,
            );
        }
    }

    pub fn allow_dual_stack_v6(fd: c_int) {
        set_int_opt(fd, IPPROTO_IPV6, IPV6_V6ONLY, 0);
    }

    pub fn tune_accepted(stream: &TcpStream, tcp_notsent_lowat: u32, socket_buf_kb: usize) {
        let fd = stream.as_raw_fd();
        set_int_opt(fd, SOL_SOCKET, SO_KEEPALIVE, 1);
        set_int_opt(fd, IPPROTO_TCP, TCP_KEEPIDLE, 15);
        set_int_opt(fd, IPPROTO_TCP, TCP_KEEPINTVL, 5);
        set_int_opt(fd, IPPROTO_TCP, TCP_KEEPCNT, 3);
        set_int_opt(fd, IPPROTO_TCP, TCP_QUICKACK, 1);
        set_int_opt(fd, IPPROTO_IP, IP_TOS, DSCP_EF_TOS);
        set_int_opt(fd, SOL_SOCKET, SO_BUSY_POLL, 50);

        if tcp_notsent_lowat > 0 {
            let lowat = tcp_notsent_lowat.min(i32::MAX as u32) as c_int;
            set_int_opt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, lowat);
        }
        if socket_buf_kb > 0 {
            let bytes = socket_buf_kb
                .saturating_mul(1024)
                .min(i32::MAX as usize) as c_int;
            set_int_opt(fd, SOL_SOCKET, SO_RCVBUF, bytes);
            set_int_opt(fd, SOL_SOCKET, SO_SNDBUF, bytes);
        }
    }

    #[inline]
    pub fn arm_quickack(fd: i32) {
        if fd >= 0 {
            set_int_opt(fd, IPPROTO_TCP, TCP_QUICKACK, 1);
        }
    }
}

/// Binds a high-backlog TCP listener configured for low-latency relay forwarding.
pub fn bind_tcp_listener(addr: SocketAddr, socket_buf_kb: usize) -> std::io::Result<TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(v6) => {
            let s = TcpSocket::new_v6()?;
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")
            ))]
            if v6.ip().is_unspecified() {
                use std::os::fd::AsRawFd;
                linux_sock::allow_dual_stack_v6(s.as_raw_fd());
            }
            #[cfg(not(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")
            )))]
            let _ = v6;
            s
        }
    };

    #[cfg(unix)]
    socket.set_reuseaddr(true)?;

    if socket_buf_kb > 0 {
        let bytes = socket_buf_kb
            .saturating_mul(1024)
            .min(u32::MAX as usize) as u32;
        socket.set_recv_buffer_size(bytes)?;
        socket.set_send_buffer_size(bytes)?;
    }

    socket.bind(addr)?;
    socket.listen(1024)
}

/// Applies `TCP_NODELAY`, Linux `TCP_QUICKACK`, `TCP_NOTSENT_LOWAT`, and aggressive keepalives.
pub fn tune_accepted_socket(stream: &TcpStream, tcp_notsent_lowat: u32, socket_buf_kb: usize) {
    let _ = stream.set_nodelay(true);
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")
    ))]
    linux_sock::tune_accepted(stream, tcp_notsent_lowat, socket_buf_kb);
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")
    )))]
    let _ = (tcp_notsent_lowat, socket_buf_kb);
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")
))]
#[inline]
pub fn raw_socket_fd(stream: &TcpStream) -> i32 {
    use std::os::fd::AsRawFd;
    stream.as_raw_fd()
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")
)))]
#[inline]
pub fn raw_socket_fd(_stream: &TcpStream) -> i32 {
    -1
}

/// Re-arms Linux `TCP_QUICKACK` when transitioning back to waiting for packets after an idle read.
#[inline]
pub fn arm_quickack(fd: i32) {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")
    ))]
    linux_sock::arm_quickack(fd);
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")
    )))]
    let _ = fd;
}
