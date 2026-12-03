#[path = "../../../../src/quick_support_paired_args.rs"]
mod paired_args;
#[path = "../../../../src/quick_support_startup.rs"]
mod startup;

#[test]
fn private_launch_never_selects_legacy_startup() {
    for args in [
        vec!["--quick-support-private-pipes"],
        vec!["--quick-support-private-pipes", "pipe-a", "pipe-b"],
        vec!["--server", "--quick-support-private-pipes", "a", "b"],
        vec!["--install", "--quick-support-private-pipes=a"],
        vec!["--", "--quick-support-private-pipes", "a", "b"],
        vec!["--quick-support-control-pipe"],
        vec![
            "--quick-support-control-pipe",
            r"\\.\pipe\mtg-quick-support-0000000000000000000000000000000000000000000000000000000000000000",
        ],
        vec!["--quick-support-control-pipe=pipe"],
    ] {
        assert!(startup::is_private_launch(args));
    }
    assert!(startup::private_launch().is_none());
}

#[test]
fn ordinary_startup_arguments_keep_the_existing_path() {
    for args in [
        vec![],
        vec!["--server"],
        vec!["--quick_support"],
        vec!["--connect", "123456789"],
    ] {
        assert!(!startup::is_private_launch(args));
    }
}

#[test]
fn private_receiver_accepts_only_distinct_relay_and_control_arguments() {
    use paired_args::paired_pipes;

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
        assert!(startup::is_private_launch(&args));
        assert!(paired_pipes(args.into_iter().map(Into::into)).is_none());
    }
}
