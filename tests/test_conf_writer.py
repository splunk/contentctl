from contentctl.output.conf_writer import ConfWriter


def test_tojson_writes_compact_json():
    value = {"risk_score": 10, "analytic_story": ["Data Destruction, Part 1", "b: c"]}

    j2_env = ConfWriter.getJ2Environment()
    output = j2_env.from_string("{{ value | tojson }}").render(value=value)

    # No whitespace between the items, but the strings themselves are unchanged
    assert (
        output
        == '{"analytic_story":["Data Destruction, Part 1","b: c"],"risk_score":10}'
    )
