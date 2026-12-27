import pandas as pd

from jarvis_ids.evaluate import host_split


def test_host_split_has_no_overlap():
    sources = pd.DataFrame(
        {
            "src_ip": [f"10.0.0.{i}" for i in range(1, 21)],
            "label": ["normal"] * 10 + ["port_scan"] * 10,
        }
    )
    train, test = host_split(sources)
    assert train.isdisjoint(test)
    assert len(train) + len(test) == 20
