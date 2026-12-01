"""
Sample mitmproxy addon (created by mitmproxy GUI)

Register this file under Settings -> Python scripts. mitmproxy calls the
methods (hooks) below for every flow and reloads the file automatically
when you save it.

Common hooks:
  request(flow)   after a request was received (modify it before it is sent to the server)
  response(flow)  after a response was received (modify it before it is returned to the client)

Frequently used attributes:
  flow.request.method / url / pretty_host / path / headers / text
  flow.response.status_code / headers / text
"""

import logging

from mitmproxy import http

logger = logging.getLogger(__name__)


class SampleAddon:
    def request(self, flow: http.HTTPFlow) -> None:
        # Example 1: add a header to requests for a specific host
        if flow.request.pretty_host.endswith("example.com"):
            flow.request.headers["X-Debug"] = "1"

        # Example 2: answer paths starting with /__mock__ locally (the server is not contacted)
        if flow.request.path.startswith("/__mock__"):
            flow.response = http.Response.make(
                200,
                b'{"mock": true}',
                {"Content-Type": "application/json"},
            )

    def response(self, flow: http.HTTPFlow) -> None:
        # Example 3: write server errors to the log pane
        if flow.response is not None and flow.response.status_code >= 500:
            logger.warning(
                "server error %s %s", flow.response.status_code, flow.request.pretty_url
            )


addons = [SampleAddon()]
