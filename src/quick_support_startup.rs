// Private launcher invocations stay on the authenticated receiver path.

/// Safe fallback for unsupported private arguments or builds.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) fn private_launch() -> Option<Vec<String>> {
    None
}
pub(crate) fn is_private_launch(
    args: impl IntoIterator<Item = impl AsRef<std::ffi::OsStr>>,
) -> bool {
    args.into_iter().any(|arg| {
        let arg = arg.as_ref().to_string_lossy();
        arg == "--quick-support-private-pipes"
            || arg.starts_with("--quick-support-private-pipes=")
            || arg == "--quick-support-private-relay"
            || arg.starts_with("--quick-support-private-relay=")
            || arg == "--quick-support-control-pipe"
            || arg.starts_with("--quick-support-control-pipe=")
    })
}

#[cfg(any(test, all(windows, feature = "quick-support-child")))]
pub(crate) fn paired_pipes(
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Option<(String, String)> {
    let mut args = args.into_iter();
    if args.next()? != "--quick-support-private-relay" {
        return None;
    }
    let relay = args.next()?.into_string().ok()?;
    if args.next()? != "--quick-support-control-pipe" {
        return None;
    }
    let control = args.next()?.into_string().ok()?;
    if args.next().is_some() || relay.is_empty() || control.is_empty() || relay == control {
        return None;
    }
    Some((relay, control))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_receiver_accepts_only_distinct_relay_and_control_arguments() {
        assert!(private_launch().is_none());
        let relay = "--quick-support-private-relay";
        let control = "--quick-support-control-pipe";
        assert_eq!(
            paired_pipes([relay, "relay", control, "control"].map(Into::into)),
            Some(("relay".into(), "control".into()))
        );
        for args in [
            vec![relay, "pipe", control, "pipe"],
            vec![relay, "pipe", control, ""],
            vec![relay, "pipe", control, "control", "--install"],
            vec![control, "control", relay, "pipe"],
            vec![relay, "pipe"],
        ] {
            assert!(is_private_launch(&args));
            assert!(paired_pipes(args.into_iter().map(Into::into)).is_none());
        }
    }
}
