// Copyright 2026 The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use nix::errno::Errno;
use std::os::fd::AsRawFd;

/// A BPF program which drops all incoming UDP packets.
pub(crate) const UDP_BPF_DROP_FILTER: [libc::sock_filter; 1] = [libc::sock_filter {
    code: 6, // BPF_RET | BPF_K
    jt: 0,
    jf: 0,
    k: 0,
}];

// NOTE: we can't use nix::sys::sock::getsockopt() because sockopt::Mark is not defined on Android.
// Otherwise this function could be replaced with getsockopt(&stream, sockopt::Mark).
pub(crate) fn get_mark<T: AsRawFd>(stream: &T) -> std::result::Result<u32, Errno> {
    type R = u32;
    const EXPECTED_LEN: libc::socklen_t = std::mem::size_of::<R>() as libc::socklen_t;
    let mut optval: R = 0;
    let mut optlen = EXPECTED_LEN;
    // SAFETY: We check for success after this call with Errno::result().
    let res = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mut optval as *mut R as *mut libc::c_void,
            &mut optlen,
        )
    };
    Errno::result(res)?;
    debug_assert_eq!(optlen, EXPECTED_LEN);
    Ok(optval)
}

pub(crate) fn attach_filter<T: AsRawFd>(
    socket: &T,
    filter: &[libc::sock_filter],
) -> std::result::Result<(), Errno> {
    let filter_len = u16::try_from(filter.len()).map_err(|_| Errno::EINVAL)?;
    let prog = libc::sock_fprog { len: filter_len, filter: filter.as_ptr() as *mut _ };
    // SAFETY:
    // 1. `filter` is a valid slice reference, so `filter.as_ptr()` and `filter.len()` describe a
    //    valid contiguous buffer of `sock_filter` instructions. `prog` is stack-allocated and
    //    remains valid for the duration of the `setsockopt` syscall.
    // 2. If `filter` contains an invalid BPF program, the Linux kernel's BPF verifier rejects it
    //    and returns an error (e.g. EINVAL/EFAULT) rather than causing undefined behavior or memory
    //    unsoundness.
    // 3. We check the return value with `Errno::result(res)`.
    let res = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            &prog as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    Errno::result(res)?;
    Ok(())
}

pub(crate) fn detach_filter<T: AsRawFd>(socket: &T) -> std::result::Result<(), Errno> {
    let optval: libc::c_int = 0;
    // SAFETY: We check for success after this call with Errno::result(). According to the
    // setsockopt manpage, option_value is ignored, but we pass an int initialized to 0 here anyway.
    let res = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_DETACH_FILTER,
            &optval as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    Errno::result(res)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bpf_filter() {
        let server_socket = std::net::UdpSocket::bind("[::1]:0").unwrap();
        server_socket.set_read_timeout(Some(std::time::Duration::from_millis(100))).unwrap();
        let server_addr = server_socket.local_addr().unwrap();

        let client_socket = std::net::UdpSocket::bind("[::1]:0").unwrap();

        // 1. Without filter: sending a packet should be receivable.
        client_socket.send_to(b"hello unfiltered", server_addr).unwrap();
        let mut buf = [0u8; 128];
        let (len, _) = server_socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"hello unfiltered");

        // 2. Attach drop filter: sending a packet should be dropped by kernel.
        assert!(attach_filter(&server_socket, &UDP_BPF_DROP_FILTER).is_ok());
        client_socket.send_to(b"hello dropped", server_addr).unwrap();
        let err = server_socket.recv_from(&mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);

        // 3. Detach filter: sending a packet should be received again.
        assert!(detach_filter(&server_socket).is_ok());
        client_socket.send_to(b"hello restored", server_addr).unwrap();
        let (len, _) = server_socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"hello restored");

        // 4. Detaching when no filter is attached should fail with ENOENT.
        assert_eq!(detach_filter(&server_socket), Err(Errno::ENOENT));
    }

    #[test]
    fn test_bpf_invalid_filter() {
        let socket = std::net::UdpSocket::bind("[::]:0").unwrap();

        // 1. Invalid BPF opcode (0xFFFF).
        let invalid_opcode_filter = [libc::sock_filter { code: 0xFFFF, jt: 0, jf: 0, k: 0 }];
        assert_eq!(attach_filter(&socket, &invalid_opcode_filter), Err(Errno::EINVAL));

        // 2. Out-of-bounds jump offset
        let invalid_jump_filter = [libc::sock_filter {
            code: 5, // BPF_JMP | BPF_K
            jt: 255,
            jf: 255,
            k: 0,
        }];
        assert_eq!(attach_filter(&socket, &invalid_jump_filter), Err(Errno::EINVAL));
    }
}
