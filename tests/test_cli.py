from jarvis_ids.cli import build_parser


def test_cli_exposes_watch_and_dashboard():
    parser = build_parser()
    watch = parser.parse_args(["watch"])
    dashboard = parser.parse_args(["dashboard", "--port", "8502"])
    assert watch.command == "watch"
    assert dashboard.command == "dashboard"
    assert dashboard.port == 8502
