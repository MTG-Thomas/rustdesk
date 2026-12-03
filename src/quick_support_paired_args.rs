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
