//! Process limits and SIGTERM handling for the hanzo-vm process.

/// Raise RLIMIT_NOFILE: to `want` when given, else the soft limit to the hard
/// limit. A VM serving virtio-fs shares holds one descriptor per open guest
/// file, and the 1024 default runs out under databases.
pub(crate) fn raise_nofile(want: Option<u64>) {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return;
    }
    let target = want.map_or(lim.rlim_max, |n| n as libc::rlim_t);
    let new = libc::rlimit {
        rlim_cur: target,
        rlim_max: lim.rlim_max.max(target),
    };
    if new.rlim_cur == lim.rlim_cur && new.rlim_max == lim.rlim_max {
        return;
    }
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &new) } != 0 {
        // Raising the hard limit needs CAP_SYS_RESOURCE; settle for the hard limit.
        let capped = libc::rlimit {
            rlim_cur: target.min(lim.rlim_max),
            rlim_max: lim.rlim_max,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &capped) } != 0 {
            eprintln!(
                "hanzo-vm: setrlimit(NOFILE, {}): {}",
                capped.rlim_cur,
                std::io::Error::last_os_error()
            );
        }
    }
}

#[cfg(test)]
fn nofile() -> (u64, u64) {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) };
    (lim.rlim_cur as u64, lim.rlim_max as u64)
}

/// Handle SIGTERM: pass it to the guest commands, give them `grace` to exit
/// (the normal path then stops the VM and syncs its disk), and exit 143 if they
/// do not. A second SIGTERM exits at once. Call before any thread is spawned so
/// every thread inherits the blocked mask and only the waiter sees the signal.
pub(crate) fn handle_sigterm(grace: std::time::Duration) {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            return;
        }
        std::thread::Builder::new()
            .name("sigterm".into())
            .spawn(move || {
                let mut sig = 0;
                if libc::sigwait(&set, &mut sig) != 0 {
                    return;
                }
                let told = vm::terminate_execs();
                eprintln!("hanzo-vm: SIGTERM: stopping {told} guest command(s), grace {grace:?}");
                if told > 0 {
                    std::thread::spawn(move || {
                        std::thread::sleep(grace);
                        eprintln!("hanzo-vm: grace expired");
                        std::process::exit(143);
                    });
                    libc::sigwait(&set, &mut sig);
                }
                std::process::exit(143);
            })
            .ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nofile_soft_limit_reaches_hard_limit() {
        let (_, hard) = nofile();
        raise_nofile(None);
        assert_eq!(nofile(), (hard, hard));
        raise_nofile(Some(512));
        assert_eq!(nofile().0, 512);
        raise_nofile(None);
        assert_eq!(nofile().0, hard);
    }
}
