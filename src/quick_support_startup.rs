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
