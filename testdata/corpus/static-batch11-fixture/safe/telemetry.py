import openlit

openlit.init(
    guards=[openlit.PII(action="redact")],
    guard_fail_open=False,
)
