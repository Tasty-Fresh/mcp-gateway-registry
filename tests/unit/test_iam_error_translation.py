"""Regression: Graph directory permission failures must be actionable, not 502."""

import httpx
import pytest
from fastapi import HTTPException

from registry.api.management_routes import _translate_iam_error


def _graph_error(status_code: int) -> httpx.HTTPStatusError:
    request = httpx.Request("GET", "https://graph.microsoft.com/v1.0/users?$top=500")
    response = httpx.Response(status_code, request=request)
    return httpx.HTTPStatusError("graph failure", request=request, response=response)


@pytest.mark.parametrize("status_code", [401, 403])
def test_graph_directory_denial_is_actionable_503(status_code):
    exc = _translate_iam_error(_graph_error(status_code))
    assert exc.status_code == 503
    assert "User.ReadBasic.All" in exc.detail
    assert "Graph" in exc.detail


def test_non_graph_failure_remains_generic_502():
    request = httpx.Request("GET", "https://idp.example.test/users")
    response = httpx.Response(403, request=request)
    exc = _translate_iam_error(
        httpx.HTTPStatusError("idp failure", request=request, response=response)
    )
    assert exc.status_code == 502
    assert exc.detail == "IAM provider error"
