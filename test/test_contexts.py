from unittest.mock import Mock

import pytest

from deptective.containers import Container
from deptective.strace import ParseError, ParsingContext


def test_failed_start_can_be_retried():
    container = Container(None, client=Mock(), image_name="local-test")
    container.start = Mock(side_effect=[RuntimeError("start failed"), None])
    container.stop = Mock()
    with pytest.raises(RuntimeError, match="start failed"), container:
        pytest.fail("failed startup entered the context")

    with container, container:
        container.stop.assert_not_called()
    assert container.start.call_count == 2
    container.stop.assert_called_once_with()


def test_child_cursor_commits_on_success_only():
    cursor = ParsingContext("ab")
    with cursor as child:
        assert child is not cursor
        assert child.expect("a") == "a"
        assert cursor.tell() == 0
    assert cursor.tell() == 1

    with pytest.raises(ParseError), cursor as child:
        child.expect("b")
        child.expect("c")
    assert cursor.tell() == 1
    assert cursor.expect("b") == "b"


def test_failed_child_start_removes_the_container():
    client = Mock()
    child = client.containers.create.return_value
    child.start.side_effect = RuntimeError("child start failed")
    container = Container(None, client=client, image_name="local-test")
    container.start = Mock()
    container.stop = Mock()
    container._image = Mock()
    with pytest.raises(RuntimeError, match="child start failed"):
        container.create(["true"])
    child.remove.assert_called_once_with(force=True)
    child.wait.assert_called_once_with(condition="removed")
    container.stop.assert_called_once_with()
