import msgpack

from ddapm_test_agent.trace import V1ChunkKeys
from ddapm_test_agent.trace import V1SpanKeys
from ddapm_test_agent.trace import decode_v1


def test_v1_span_without_service_decodes_to_empty_string():
    # A v1 payload omits an empty service instead of sending "".
    span = {
        V1SpanKeys.SPAN_ID: 1234,
    }

    chunk = {
        V1ChunkKeys.SPANS: [span],
    }

    data = msgpack.packb({11: [chunk]})

    result = decode_v1(data)

    assert result[0][0]["span_id"] == 1234
    assert result[0][0]["service"] == ""


def test_v1_span_service_string_table_index_zero_decodes_to_empty_string():
    # String table index 0 is the reserved empty string.
    span = {
        V1SpanKeys.SPAN_ID: 1234,
        V1SpanKeys.SERVICE: 0,
    }

    chunk = {
        V1ChunkKeys.SPANS: [span],
    }

    data = msgpack.packb({11: [chunk]})

    result = decode_v1(data)

    assert result[0][0]["service"] == ""
