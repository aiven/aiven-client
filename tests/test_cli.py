# Copyright 2015, Aiven, https://aiven.io/
#
# This file is under the Apache License, Version 2.0.
# See the file `LICENSE` for details.
from __future__ import annotations

from aiven.client import AivenClient, argx
from aiven.client.argx import UserError
from aiven.client.cli import EOL_ADVANCE_WARNING_TIME, AivenCLI, ClientFactory, convert_str_to_value
from aiven.client.common import UNDEFINED
from argparse import Namespace
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from pytest import CaptureFixture, LogCaptureFixture
from requests import Session
from typing import Any, cast
from unittest import mock
from unittest.mock import ANY, MagicMock, patch

import errno
import json
import os
import pytest
import random
import string
import tempfile
import uuid

EXIT_CODE_INVALID_USAGE = 2


def test_cli() -> None:
    with pytest.raises(SystemExit) as excinfo:
        AivenCLI().run(args=["--help"])
    assert excinfo.value.code == 0


def test_cloud_list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.get_clouds.return_value = [{"cloud_name": "google-europe-west1"}]
    assert build_aiven_cli(aiven_client).run(args=["cloud", "list"]) is None
    aiven_client.get_clouds.assert_called_once_with(project="")


SERVICE_TYPES = {
    "pg": {
        "description": "PostgreSQL",
        "service_plans": [
            {
                "service_type": "pg",
                "service_plan": "startup-4",
                "node_count": 1,
                "regions": {
                    "google-europe-west1": {
                        "price_usd": "0.10",
                        "node_cpu_count": 2,
                        "node_memory_mb": 4096,
                        "disk_space_mb": 81920,
                    }
                },
            }
        ],
        "user_config_schema": {
            "type": "object",
            "properties": {"pg_version": {"type": "string", "title": "PostgreSQL major version"}},
        },
    }
}


def test_service_plans(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec=AivenClient)
    aiven_client.auth_token = "token"
    aiven_client.get_service_types.return_value = SERVICE_TYPES
    args = ["service", "plans", "--project", "myproject", "--cloud", "google-europe-west1"]
    assert build_aiven_cli(aiven_client).run(args=args) is None
    aiven_client.get_service_types.assert_called_once_with(project="myproject")
    out = capsys.readouterr().out
    assert "pg:startup-4" in out
    assert "$0.100/h" in out
    assert "Startup-4 (2 CPU, 4 GB RAM, 80 GB disk)" in out


def test_service_types_v(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.get_service_types.return_value = SERVICE_TYPES
    assert build_aiven_cli(aiven_client).run(args=["service", "types", "-v", "--project", "myproject"]) is None
    aiven_client.get_service_types.assert_called_once_with(project="myproject")
    out = capsys.readouterr().out
    assert "Service type 'pg' options:" in out
    assert "pg_version" in out


def test_service_user_create() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    args = ["service", "user-create", "--project", "myproject", "service", "--username", "username"]
    assert build_aiven_cli(aiven_client).run(args=args) is None
    aiven_client.create_service_user.assert_called_once_with(
        project="myproject", service="service", username="username", extra_params={}
    )


def test_service_user_create_valkey_acl_databases() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    args = [
        "service",
        "user-create",
        "--project",
        "myproject",
        "service",
        "--username",
        "username",
        "--valkey-acl-keys",
        "prefix*",
        "--valkey-acl-databases",
        "0 3",
    ]
    assert build_aiven_cli(aiven_client).run(args=args) is None
    aiven_client.create_service_user.assert_called_once_with(
        project="myproject",
        service="service",
        username="username",
        extra_params={"access_control": {"valkey_acl_keys": ["prefix*"], "valkey_acl_databases": ["0", "3"]}},
    )


def test_service_user_set_access_control_valkey_acl_databases() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    args = [
        "service",
        "user-set-access-control",
        "--project",
        "myproject",
        "service",
        "--username",
        "username",
        "--valkey-acl-databases",
        "resetdbs",
    ]
    assert build_aiven_cli(aiven_client).run(args=args) is None
    aiven_client.set_service_user_access_control.assert_called_once_with(
        project="myproject",
        service="service",
        username="username",
        access_control={"valkey_acl_databases": ["resetdbs"]},
    )


@pytest.mark.parametrize(
    "command_line, expected_post_data",
    [
        (
            "service topic-create --project project1 --partitions 42 --replication 4 service1 topic1",
            {
                "topic_name": "topic1",
                "partitions": 42,
                "replication": 4,
                "cleanup_policy": "delete",
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "tags": [],
            },
        ),
        (
            (
                "service topic-create --project project1 --partitions 42 --replication 4 "
                + "--tag key-_1=value1 --tag key2=az,.0-9_ service1 topic1"
            ),
            {
                "topic_name": "topic1",
                "partitions": 42,
                "replication": 4,
                "cleanup_policy": "delete",
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "tags": [{"key": "key-_1", "value": "value1"}, {"key": "key2", "value": "az,.0-9_"}],
            },
        ),
        (
            (
                "service topic-create --project project1 --partitions 42 --replication 4 "
                + "--cleanup-policy compact --min-insync-replicas 3 "
                + "--retention-bytes 1024 --retention 1 service1 topic1"
            ),
            {
                "topic_name": "topic1",
                "partitions": 42,
                "replication": 4,
                "cleanup_policy": "compact",
                "min_insync_replicas": 3,
                "retention_bytes": 1024,
                "retention_hours": 1,
                "tags": [],
            },
        ),
        (
            (
                "service topic-create --project project1 --partitions 1 --replication 2 "
                + "--retention 1 --retention-ms 123 service1 topic1"
            ),
            {
                "topic_name": "topic1",
                "cleanup_policy": "delete",
                "partitions": 1,
                "replication": 2,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": 1,
                "config": {"retention_ms": 123},
                "tags": [],
            },
        ),
        (
            (
                "service topic-create --project project1 --partitions 1 --replication 2 "
                + "--remote-storage-enable --local-retention-bytes 10 --local-retention-ms 100 service1 topic1"
            ),
            {
                "topic_name": "topic1",
                "cleanup_policy": "delete",
                "partitions": 1,
                "replication": 2,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "config": {
                    "remote_storage_enable": True,
                    "local_retention_bytes": 10,
                    "local_retention_ms": 100,
                },
                "tags": [],
            },
        ),
        (
            (
                "service topic-create --project project1 --partitions 1 --replication 2 "
                + "--remote-storage-disable service1 topic1"
            ),
            {
                "topic_name": "topic1",
                "cleanup_policy": "delete",
                "partitions": 1,
                "replication": 2,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "config": {
                    "remote_storage_enable": False,
                },
                "tags": [],
            },
        ),
        (
            ("service topic-create --project project1 --partitions 1 --replication 1 --diskless-enable service1 topic1"),
            {
                "topic_name": "topic1",
                "cleanup_policy": "delete",
                "partitions": 1,
                "replication": 1,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "config": {
                    "diskless_enable": True,
                },
                "tags": [],
            },
        ),
        (
            (
                "service topic-create --project project1 --partitions 1 --replication 1 "
                + "--diskless-disable service1 topic1"
            ),
            {
                "topic_name": "topic1",
                "cleanup_policy": "delete",
                "partitions": 1,
                "replication": 1,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "config": {
                    "diskless_enable": False,
                },
                "tags": [],
            },
        ),
        (
            (
                "service topic-create --project project1 --partitions 1 --replication 1 "
                + "--unclean-leader-election-enable service1 topic1"
            ),
            {
                "topic_name": "topic1",
                "cleanup_policy": "delete",
                "partitions": 1,
                "replication": 1,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "config": {
                    "unclean_leader_election_enable": True,
                },
                "tags": [],
            },
        ),
        (
            (
                "service topic-create --project project1 --partitions 1 --replication 1 "
                + "--unclean-leader-election-disable service1 topic1"
            ),
            {
                "topic_name": "topic1",
                "cleanup_policy": "delete",
                "partitions": 1,
                "replication": 1,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "config": {
                    "unclean_leader_election_enable": False,
                },
                "tags": [],
            },
        ),
    ],
)
def test_service_topic_create(command_line: str, expected_post_data: Mapping[str, str | int | None]) -> None:
    client = AivenClient("")
    session = MagicMock(spec=Session)
    session.post.return_value = MagicMock(status_code=200, json=MagicMock(return_value={}), content=b"{}", reason="OK")
    client.session = session
    cli = build_aiven_cli(client)
    assert cli.run(args=command_line.split(" ")) is None
    session.post.assert_called_once_with(
        "/v1/project/project1/service/service1/topic",
        headers=ANY,
        params=ANY,
        data=ANY,  # checked below
    )
    data_dict = json.loads(session.post.call_args_list[0].kwargs["data"])
    assert data_dict == expected_post_data


@pytest.mark.parametrize(
    "command_line, expected_put_data",
    [
        (
            (
                "service topic-update --project project1 --partitions 42 --replication 3 "
                + "--retention 11 --retention-bytes 500 service1 topic1"
            ),
            {
                "min_insync_replicas": None,
                "partitions": 42,
                "replication": 3,
                "retention_bytes": 500,
                "retention_hours": 11,
            },
        ),
        (
            (
                "service topic-update --project project1 --partitions 42 "
                + "--untag key-_1 --untag key123 --tag key3=az,.0-9_ --tag key234=foo service1 topic1"
            ),
            {
                "min_insync_replicas": None,
                "partitions": 42,
                "replication": None,
                "retention_bytes": None,
                "retention_hours": None,
                "tags": [{"key": "key3", "value": "az,.0-9_"}, {"key": "key234", "value": "foo"}],
            },
        ),
        (
            ("service topic-update --project project1 --partitions 1 --retention 1 --retention-ms 123 service1 topic1"),
            {
                "partitions": 1,
                "replication": None,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": 1,
                "config": {"retention_ms": 123},
            },
        ),
        (
            (
                "service topic-update --project project1 --partitions 1 --replication 2 "
                + "--remote-storage-enable --local-retention-bytes 10 --local-retention-ms 100 service1 topic1"
            ),
            {
                "partitions": 1,
                "replication": 2,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "config": {
                    "remote_storage_enable": True,
                    "local_retention_bytes": 10,
                    "local_retention_ms": 100,
                },
            },
        ),
        (
            (
                "service topic-update --project project1 --partitions 1 --replication 2 "
                + "--remote-storage-disable service1 topic1"
            ),
            {
                "partitions": 1,
                "replication": 2,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "config": {
                    "remote_storage_enable": False,
                },
            },
        ),
        (
            (
                # Update an existing diskless topic
                "service topic-update --project project1 --partitions 1 --diskless-enable service1 topic1"
            ),
            {
                "partitions": 1,
                "replication": None,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "config": {
                    # diskless is already enable, but it has to be set explicitly since partial update is not supported
                    "diskless_enable": True,
                },
            },
        ),
        (
            (
                # Update an existing non-diskless topic on an diskless service
                "service topic-update --project project1 --partitions 1 --diskless-disable service1 topic1"
            ),
            {
                "partitions": 1,
                "replication": None,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "config": {
                    # diskless is already disable, but it has to be set explicitly since partial update is not supported
                    "diskless_enable": False,
                },
            },
        ),
        (
            ("service topic-update --project project1 --partitions 1 --unclean-leader-election-enable service1 topic1"),
            {
                "partitions": 1,
                "replication": None,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "config": {
                    "unclean_leader_election_enable": True,
                },
            },
        ),
        (
            ("service topic-update --project project1 --partitions 1 --unclean-leader-election-disable service1 topic1"),
            {
                "partitions": 1,
                "replication": None,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "config": {
                    "unclean_leader_election_enable": False,
                },
            },
        ),
        (
            ("service topic-update --project project1 --partitions 3 --cleanup-policy delete service1 topic1"),
            {
                "partitions": 3,
                "replication": None,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": None,
                "cleanup_policy": "delete",
            },
        ),
        (
            (
                "service topic-update --project project1 --partitions 3 --cleanup-policy compact "
                + "--min-insync-replicas 2 service1 topic1"
            ),
            {
                "partitions": 3,
                "replication": None,
                "min_insync_replicas": 2,
                "retention_bytes": None,
                "retention_hours": None,
                "cleanup_policy": "compact",
            },
        ),
        (
            "service topic-update --project project1 --retention 168 service1 topic1",
            {
                "partitions": None,
                "replication": None,
                "min_insync_replicas": None,
                "retention_bytes": None,
                "retention_hours": 168,
            },
        ),
    ],
)
def test_service_topic_update(command_line: str, expected_put_data: Mapping[str, str | int | None]) -> None:
    class TestAivenClient(AivenClient):
        def __init__(self) -> None:
            super().__init__("")

        def get_service_topic(self, project: str, service: str, topic: str) -> Mapping:
            return {}

    client = TestAivenClient()
    session = MagicMock(spec=Session)
    session.put.return_value = MagicMock(
        status_code=200, json=MagicMock(return_value={"message": "updated"}), content=b'{"message":"updated"}', reason="OK"
    )
    client.session = session
    cli = build_aiven_cli(client)
    assert cli.run(args=command_line.split(" ")) is None
    session.put.assert_called_once_with(
        "/v1/project/project1/service/service1/topic/topic1",
        headers=ANY,
        params=ANY,
        data=ANY,  # checked below
    )
    data_dict = json.loads(session.put.call_args_list[0].kwargs["data"])
    assert data_dict == expected_put_data


def test_service_topic_get_includes_configs(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.get_service_topic.return_value = {
        "topic_name": "topic1",
        "partitions": [
            {
                "consumer_groups": [],
                "earliest_offset": 0,
                "isr": 3,
                "latest_offset": 42,
                "partition": 0,
                "size": 1024,
            }
        ],
        "replication": 3,
        "min_insync_replicas": 2,
        "retention_bytes": -1,
        "retention_hours": -1,
        "cleanup_policy": "delete",
        "tags": [{"key": "env", "value": "test"}],
        "config": {
            "cleanup_policy": {"value": "delete", "source": "DYNAMIC_TOPIC_CONFIG"},
            "remote_storage_enable": {"value": True, "source": "DYNAMIC_TOPIC_CONFIG"},
        },
    }

    assert (
        build_aiven_cli(aiven_client).run(args=["service", "topic-get", "--project", "project1", "service1", "topic1"])
        is None
    )

    stdout, _ = capsys.readouterr()
    assert "TOPIC_NAME" in stdout
    assert "topic1" in stdout
    assert "unlimited" in stdout
    assert "env=test" in stdout
    assert "CONFIG_NAME" in stdout
    assert "remote_storage_enable" in stdout
    assert "DYNAMIC_TOPIC_CONFIG" in stdout
    assert "PARTITION" in stdout
    assert "(No consumer groups)" in stdout


def test_service_topic_get_json_includes_configs(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.get_service_topic.return_value = {
        "partitions": [
            {
                "consumer_groups": [{"group_name": "group1", "offset": 40}],
                "share_groups": [{"group_name": "sg1", "start_offset": 37, "lag": 5}],
                "earliest_offset": 0,
                "isr": 3,
                "latest_offset": 42,
                "partition": 0,
                "size": 1024,
            }
        ],
        "config": {
            "cleanup_policy": {"value": "delete", "source": "DYNAMIC_TOPIC_CONFIG"},
        },
    }

    assert (
        build_aiven_cli(aiven_client).run(
            args=["service", "topic-get", "--project", "project1", "--json", "service1", "topic1"]
        )
        is None
    )

    stdout, _ = capsys.readouterr()
    data = json.loads(stdout)
    assert data["config"] == {"cleanup_policy": {"value": "delete", "source": "DYNAMIC_TOPIC_CONFIG"}}
    assert data["consumer_groups"] == [{"consumer_group": "group1", "lag": 2, "offset": 40, "partition": 0}]
    assert data["partitions"][0]["groups"] == 1
    assert data["share_groups"] == [{"share_group": "sg1", "lag": 5, "start_offset": 37, "partition": 0}]


def test_service_create_from_pitr() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.get_service_type.return_value = {"user_config_schema": {"type": "object", "properties": {}}}
    args = [
        "service",
        "create",
        "service-fork",
        "--project",
        "myproject",
        "--service-type",
        "pg",
        "--plan",
        "business-4",
        "--service-to-fork-from",
        "service",
        "--recovery-target-time",
        "2023-01-20 11:38:49.926085+00:00",
    ]
    assert build_aiven_cli(aiven_client).run(args=args) is None
    assert aiven_client.create_service.call_args.kwargs["user_config"] == {
        "service_to_fork_from": "service",
        "recovery_target_time": "2023-01-20 11:38:49.926085+00:00",
    }


def test_help() -> None:
    build_aiven_cli(mock.Mock(spec_set=AivenClient)).run(args=["help"])


def test_project_generate_sbom(caplog: LogCaptureFixture) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient(base_url=""))

    # Call with unsupported output extension
    assert (
        build_aiven_cli(aiven_client).run(args=["project", "generate-sbom", "--project", "123foo", "--output", "bar"]) == 1
    )
    assert "unsupported output extension. please, use one from this list: ['csv', 'spdx']" in caplog.text.lower()
    caplog.clear()

    # Valid call, but the API doesn't return what we expect
    aiven_client.get_project_sbom_download_url.return_value = {"foo": "bar"}
    assert (
        build_aiven_cli(aiven_client).run(args=["project", "generate-sbom", "--project", "123foo", "--output", "csv"]) == 1
    )
    assert "cannot retrieve a sbom download url from server" in caplog.text.lower()
    caplog.clear()

    # Valid call
    aiven_client.get_project_sbom_download_url.return_value = {"download_url": "https://foo.bar"}
    assert (
        build_aiven_cli(aiven_client).run(args=["project", "generate-sbom", "--project", "123foo", "--output", "csv"])
        is None
    )
    assert (
        build_aiven_cli(aiven_client).run(args=["project", "generate-sbom", "--project", "123foo", "--output", "spdx"])
        is None
    )
    assert not caplog.text
    aiven_client.get_project_sbom_download_url.assert_called_with(
        project="123foo",
        output_format="spdx",
    )


def test_create_user_config() -> None:
    cli = AivenCLI()
    cli.args = Namespace(
        user_config=["first.second.third=1", "first.second.with.dot=2", "main=3"],
        user_option_remove=["first.second.thirdaway", "foo"],
    )
    schema = {
        "type": "object",
        "properties": {
            "first": {
                "type": "object",
                "properties": {
                    "second": {
                        "type": "object",
                        "properties": {
                            "third": {
                                "type": "integer",
                            },
                            "thirdaway": {
                                "type": ["null", "integer"],
                            },
                            "with.dot": {
                                "type": "integer",
                            },
                        },
                    }
                },
            },
            "foo": {
                "type": ["integer", "null"],
            },
            "main": {
                "type": "integer",
            },
        },
    }
    config = cli.create_user_config(schema)
    assert config == {
        "first": {
            "second": {
                "third": 1,
                "thirdaway": None,
                "with.dot": 2,
            }
        },
        "foo": None,
        "main": 3,
    }


@pytest.mark.parametrize(
    ("user_config_args,config_type,expected_value"),
    [
        ('[{"description":"test","network":"0.0.0.0/0"}]', "array", [{"description": "test", "network": "0.0.0.0/0"}]),
        (
            '[{"description":"test","network":"0.0.0.0/0"},{"description":"test2","network":"100.1.0.0/16"}]',
            "array",
            [{"description": "test", "network": "0.0.0.0/0"}, {"description": "test2", "network": "100.1.0.0/16"}],
        ),
        (
            '[{"description":"test","network":"0.0.0.0/0"},"0.0.0.0"]',
            "array",
            [{"description": "test", "network": "0.0.0.0/0"}, "0.0.0.0"],
        ),
        ("['0.0.0.0','0.0.0/8']", "array", ["0.0.0.0", "0.0.0/8"]),
        ("123", "integer", 123),
        ("10.0", "number", 10.0),
        ("false", "boolean", False),
    ],
)
def test_convert_str_to_value(user_config_args: str, config_type: str, expected_value: str | dict) -> None:
    cli = AivenCLI()
    cli.args = Namespace()
    schema = {
        "type": config_type,
        "title": "Test",
        "description": "Just for test",
        "items": {
            "type": ["string", "object"],
            "title": "",
            "example": "test",
            "maxLength": 43,
            "properties": {
                "description": {
                    "type": "string",
                    "title": "Test description",
                    "example": "test description",
                    "maxLength": 1024,
                },
                "network": {},
            },
            "required": ["test"],
            "additionalProperties": False,
        },
        "default": ["test"],
        "maxItems": 1024,
        "property_parts": ["test"],
    }
    converted_value = convert_str_to_value(schema, user_config_args)
    assert converted_value == expected_value


@pytest.mark.parametrize(
    ("user_config_args,config_type,error_message"),
    [
        ("0.0.0.0/8,0.0.0.0", "dict", "Support for option value type(s) 'dict' not implemented"),
        ("True", "boolean", "Invalid boolean value 'True': expected one of 1, 0, true, false"),
        # ("")
    ],
)
def test_convert_str_to_value_fails(user_config_args: str, config_type: str, error_message: str) -> None:
    schema = {
        "type": config_type,
        "title": "Test",
        "description": "Just for test",
        "items": {
            "type": ["string", "object"],
            "title": "",
            "example": "test",
            "maxLength": 43,
            "properties": {
                "description": {
                    "type": "string",
                    "title": "Test description",
                    "example": "test description",
                    "maxLength": 1024,
                },
                "network": {},
            },
            "required": ["test"],
            "additionalProperties": False,
        },
        "default": ["test"],
        "maxItems": 1024,
        "property_parts": ["test"],
    }
    with pytest.raises(UserError) as excinfo:
        convert_str_to_value(schema, user_config_args)
    assert str(excinfo.value).startswith(error_message)


def build_aiven_cli(client: AivenClient, config_dir: Path | None = None) -> AivenCLI:
    # The CLI gets this environment instead of the real one, so tests never touch the config, the credentials or the
    # AIVEN_* variables of whoever runs them. Without config_dir the config directory does not exist, so the config
    # starts empty; tests that save config pass a directory of their own.
    env = {"AIVEN_CONFIG_DIR": str(config_dir or "/nonexistent"), "AIVEN_AUTH_TOKEN": "token"}
    return AivenCLI(client_factory=mock.Mock(spec_set=ClientFactory, return_value=client), env=env)


def test_service_task_create_migration_check() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.create_service_task.return_value = {
        "message": "created",
        "task": {
            "create_time": "2021-08-13T08:00:45Z",
            "result": "",
            "success": None,
            "task_id": "79803598-d09a-44bf-ae2b-34aad942f4e8",
            "task_type": "mysql_migration_check",
        },
    }

    build_aiven_cli(aiven_client).run(
        args=[
            "service",
            "task-create",
            "--operation",
            "migration_check",
            "--project",
            "test",
            "--source-service-uri",
            "mysql://root:password@source-mysql-server:3306/",
            "--ignore-dbs",
            "db1",
            "target-mysql-service-1",
        ]
    )
    aiven_client.create_service_task.assert_called_with(
        project="test",
        service="target-mysql-service-1",
        body={
            "task_type": "migration_check",
            "migration_check": {
                "source_service_uri": "mysql://root:password@source-mysql-server:3306/",
                "ignore_dbs": "db1",
            },
        },
    )


def test_service_task_get_migration_check() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.get_service_task.return_value = {
        "create_time": "2021-08-13T07:10:35Z",
        "ignore_dbs": "defaultdb",
        "result": "aiven_mysql_migrate.exceptions.NothingToMigrateException: No databases to migrate",
        "success": False,
        "task_id": "f25eac03-25f7-4de2-be6a-eb476fec1730",
        "task_type": "mysql_migration_check",
    }

    build_aiven_cli(aiven_client).run(
        args=[
            "service",
            "task-get",
            "--task-id",
            "f25eac03-25f7-4de2-be6a-eb476fec1730",
            "--project",
            "test",
            "target-mysql-service-1",
        ]
    )
    aiven_client.get_service_task.assert_called_with(
        project="test", service="target-mysql-service-1", task_id="f25eac03-25f7-4de2-be6a-eb476fec1730"
    )


def test_version_eol_check() -> None:
    fake_eol_time = datetime(2021, 9, 10, tzinfo=UTC)

    fake_time_safe = fake_eol_time - EOL_ADVANCE_WARNING_TIME - timedelta(days=1)
    fake_time_soon = fake_eol_time - EOL_ADVANCE_WARNING_TIME + timedelta(days=1)

    aiven_client = mock.Mock(spec_set=AivenClient)
    service_type = "pg"
    service_version = "9.6"
    aiven_client.get_service_versions.return_value = [
        {
            "service_type": service_type,
            "major_version": service_version,
            "aiven_end_of_life_time": "2021-09-10T00:00:00Z",
            "availability_end_time": "2021-06-12T00:00:00Z",
        }
    ]

    cli = AivenCLI(aiven_client)
    cli.client = aiven_client
    cli.confirm = mock.Mock()  # type: ignore

    # Test current time < EOL_WARNING time
    with mock.patch("aiven.client.cli.get_current_date", return_value=fake_time_safe):
        cli._do_version_eol_check(service_type, service_version)
        cli.confirm.assert_not_called()  # No confirmation should have been asked

    # Test current time > EOL_WARNING
    with mock.patch("aiven.client.cli.get_current_date", return_value=fake_time_soon):
        cli._do_version_eol_check(service_type, service_version)
        cli.confirm.assert_called()  # Confirmation should have been asked


def test_create_service_connection_pool() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.update_service_connection_pool.return_value = {"message": "created"}

    build_aiven_cli(aiven_client).run(
        args=[
            "service",
            "connection-pool-create",
            "--project",
            "testproject",
            "--dbname",
            "defaultdb",
            "--pool-name",
            "foo",
            "--pool-size=23",
            "--username",
            "avnadmin",
            "pg-foo-bar",
        ]
    )

    aiven_client.create_service_connection_pool.assert_called_with(
        project="testproject",
        service="pg-foo-bar",
        pool_name="foo",
        dbname="defaultdb",
        username="avnadmin",
        pool_size=23,
        pool_mode=None,
    )

    build_aiven_cli(aiven_client).run(
        args=[
            "service",
            "connection-pool-create",
            "--project",
            "testproject",
            "--dbname",
            "defaultdb",
            "--pool-name",
            "bar",
            "pg-foo-bar",
        ]
    )

    aiven_client.create_service_connection_pool.assert_called_with(
        project="testproject",
        service="pg-foo-bar",
        pool_name="bar",
        dbname="defaultdb",
        username=None,
        pool_size=None,
        pool_mode=None,
    )


def test_update_service_connection_pool() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.update_service_connection_pool.return_value = {"message": "updated"}

    # pin
    build_aiven_cli(aiven_client).run(
        args=[
            "service",
            "connection-pool-update",
            "--project",
            "testproject",
            "--pool-name",
            "foo",
            "--username",
            "avnadmin",
            "pg-foo-bar",
        ]
    )

    aiven_client.update_service_connection_pool.assert_called_with(
        project="testproject",
        service="pg-foo-bar",
        pool_name="foo",
        dbname=None,
        username="avnadmin",
        pool_size=None,
        pool_mode=None,
    )

    # unpin
    build_aiven_cli(aiven_client).run(
        args=[
            "service",
            "connection-pool-update",
            "--project",
            "testproject",
            "--pool-name",
            "foo",
            "--username",
            "",
            "pg-foo-bar",
        ]
    )

    aiven_client.update_service_connection_pool.assert_called_with(
        project="testproject",
        service="pg-foo-bar",
        pool_name="foo",
        dbname=None,
        username=None,
        pool_size=None,
        pool_mode=None,
    )

    # leave username as is, change pool-size instead
    build_aiven_cli(aiven_client).run(
        args=[
            "service",
            "connection-pool-update",
            "--project",
            "testproject",
            "--pool-name",
            "foo",
            "--pool-size",
            "42",
            "pg-foo-bar",
        ]
    )

    aiven_client.update_service_connection_pool.assert_called_with(
        project="testproject", service="pg-foo-bar", pool_name="foo", dbname=None, pool_size=42, pool_mode=None
    )


def test_get_project(caplog: LogCaptureFixture, tmp_path: Path) -> None:
    # https://github.com/aiven/aiven-client/issues/246
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.get_services.side_effect = lambda project: []
    args = ["service", "list"]
    assert build_aiven_cli(aiven_client).run(args=args) == 1
    assert "specify project" in caplog.text.lower()
    caplog.clear()
    assert build_aiven_cli(aiven_client).run(args=args + ["--project", "project_0"]) is None
    assert not caplog.text
    (tmp_path / "aiven-client.json").write_text(json.dumps({"default_project": "project_1"}))
    assert build_aiven_cli(aiven_client, config_dir=tmp_path).run(args=args) is None
    assert not caplog.text


@pytest.mark.parametrize(
    ("args", "expected_project"),
    [([], "env-project"), (["--project", "flag-project"], "flag-project")],
)
def test_get_project_from_environment(tmp_path: Path, args: list[str], expected_project: str) -> None:
    # AIVEN_PROJECT wins over the default project in the config file, and --project wins over both.
    (tmp_path / "aiven-client.json").write_text(json.dumps({"default_project": "config-project"}))
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.get_services.return_value = []
    env = {"AIVEN_CONFIG_DIR": str(tmp_path), "AIVEN_AUTH_TOKEN": "token", "AIVEN_PROJECT": "env-project"}
    cli = AivenCLI(client_factory=mock.Mock(spec_set=ClientFactory, return_value=aiven_client), env=env)
    assert cli.run(args=["service", "list", *args]) is None
    aiven_client.get_services.assert_called_once_with(project=expected_project)


def test_user_logout() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    assert build_aiven_cli(aiven_client).run(["user", "logout"]) is None
    aiven_client.access_token_revoke.assert_called()

    aiven_client = mock.Mock(spec_set=AivenClient)
    assert build_aiven_cli(aiven_client).run(["user", "logout", "--no-token-revoke"]) is None
    aiven_client.access_token_revoke.assert_not_called()


def test_user_logout_removes_credentials_file(tmp_path: Path) -> None:
    credentials_file = tmp_path / "aiven-credentials.json"
    credentials_file.write_text(json.dumps({"auth_token": "token", "user_email": "user@example.com"}))
    assert build_aiven_cli(mock.Mock(spec_set=AivenClient), config_dir=tmp_path).run(["user", "logout"]) is None
    assert not credentials_file.exists()


def test_oauth2_clients_list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)

    aiven_client.list_oauth2_clients.return_value = {
        "oauth2_clients": [
            {
                "client_id": str(uuid.uuid4()),
                "name": "dummy-client",
                "description": "dummy client",
            }
        ]
    }

    build_aiven_cli(aiven_client).run(args=["account", "oauth2-client", "list", "a2313127"])

    aiven_client.list_oauth2_clients.assert_called_with("a2313127")


def test_oauth2_client_get() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    oauth2_client_id = str(uuid.uuid4())

    aiven_client.get_oauth2_client.return_value = {
        "client_id": oauth2_client_id,
        "name": "dummy-client",
        "description": "dummy client",
    }

    build_aiven_cli(aiven_client).run(
        args=["account", "oauth2-client", "get", "a2313127", "--oauth2-client-id", oauth2_client_id]
    )

    aiven_client.get_oauth2_client.assert_called_with("a2313127", oauth2_client_id)


def test_oauth2_client_update() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    oauth2_client_id = str(uuid.uuid4())

    aiven_client.update_oauth2_client.return_value = {
        "client_id": oauth2_client_id,
        "name": "dummy-client",
        "description": "dummy client",
    }

    build_aiven_cli(aiven_client).run(
        args=["account", "oauth2-client", "update", "a2313127", "--oauth2-client-id", oauth2_client_id, "--name", "new-name"]
    )

    aiven_client.update_oauth2_client.assert_called_with(
        account_id="a2313127",
        client_id=oauth2_client_id,
        name="new-name",
        description=None,
    )


def test_oauth2_client_remove() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    oauth2_client_id = str(uuid.uuid4())

    aiven_client.delete_oauth2_client.return_value = {}

    build_aiven_cli(aiven_client).run(
        args=["account", "oauth2-client", "delete", "a2313127", "--oauth2-client-id", oauth2_client_id]
    )

    aiven_client.delete_oauth2_client.assert_called_with("a2313127", oauth2_client_id)


def test_oauth2_client_redirects_list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    oauth2_client_id = str(uuid.uuid4())

    aiven_client.list_oauth2_client_redirects.return_value = {"redirects": []}

    build_aiven_cli(aiven_client).run(
        args=["account", "oauth2-client", "redirect-list", "a2313127", "--oauth2-client-id", oauth2_client_id]
    )

    aiven_client.list_oauth2_client_redirects.assert_called_with("a2313127", oauth2_client_id)


def test_oauth2_client_redirect_create() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    oauth2_client_id = str(uuid.uuid4())

    aiven_client.create_oauth2_client_redirect.return_value = {}

    build_aiven_cli(aiven_client).run(
        args=[
            "account",
            "oauth2-client",
            "redirect-create",
            "a2313127",
            "--oauth2-client-id",
            oauth2_client_id,
            "--redirect-uri",
            "https://example.com",
        ]
    )

    aiven_client.create_oauth2_client_redirect.assert_called_with("a2313127", oauth2_client_id, "https://example.com")


def test_oauth2_client_redirect_delete() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    oauth2_client_id = str(uuid.uuid4())

    aiven_client.delete_oauth2_client_redirect.return_value = {}

    build_aiven_cli(aiven_client).run(
        args=[
            "account",
            "oauth2-client",
            "redirect-delete",
            "a2313127",
            "--oauth2-client-id",
            oauth2_client_id,
            "--redirect-uri-id",
            "123",
        ]
    )

    aiven_client.delete_oauth2_client_redirect.assert_called_with("a2313127", oauth2_client_id, "123")


def test_oauth2_client_secrets_list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    oauth2_client_id = str(uuid.uuid4())

    aiven_client.list_oauth2_client_secrets.return_value = {"secrets": []}

    build_aiven_cli(aiven_client).run(
        args=["account", "oauth2-client", "secret-list", "a2313127", "--oauth2-client-id", oauth2_client_id]
    )

    aiven_client.list_oauth2_client_secrets.assert_called_with("a2313127", oauth2_client_id)


def test_oauth2_client_secret_create() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    oauth2_client_id = str(uuid.uuid4())
    secret_id = str(uuid.uuid4())

    aiven_client.create_oauth2_client_secret.return_value = {
        "secret_id": secret_id,
        "secret": "random-secret-string",
        "secret_suffix": "string",
    }

    build_aiven_cli(aiven_client).run(
        args=["account", "oauth2-client", "secret-create", "a2313127", "--oauth2-client-id", oauth2_client_id]
    )

    aiven_client.create_oauth2_client_secret.assert_called_with("a2313127", oauth2_client_id)


def test_oauth2_client_secret_delete() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    oauth2_client_id = str(uuid.uuid4())

    aiven_client.delete_oauth2_client_secret.return_value = {}

    build_aiven_cli(aiven_client).run(
        args=[
            "account",
            "oauth2-client",
            "secret-delete",
            "a2313127",
            "--oauth2-client-id",
            oauth2_client_id,
            "--secret-id",
            "123",
        ]
    )

    aiven_client.delete_oauth2_client_secret.assert_called_with("a2313127", oauth2_client_id, "123")


def test_create_oauth2_client() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)

    created_client_id = None

    def _create_client(account_id: str, name: str, description: str | None = None) -> Mapping:
        nonlocal created_client_id

        created_client_id = str(uuid.uuid4())

        return {
            "client_id": created_client_id,
            "name": name,
            "description": description,
        }

    def _create_redirect(account_id: str, client_id: str, uri: str) -> Mapping:
        return {
            "redirect_id": 127,
            "redirect_uri": uri,
        }

    aiven_client.create_oauth2_client.side_effect = _create_client
    aiven_client.create_oauth2_client_redirect.side_effect = _create_redirect
    aiven_client.create_oauth2_client_secret.return_value = {"secret_id": str(uuid.uuid4()), "secret": "MySecret"}

    build_aiven_cli(aiven_client).run(
        args=[
            "account",
            "oauth2-client",
            "create",
            "a2313127",
            "--name",
            "MyOAuth2App",
            "--redirect-uri",
            "https://example.com/redirect",
            "--description",
            "My description",
        ]
    )

    aiven_client.create_oauth2_client.assert_called_with(
        "a2313127",
        name="MyOAuth2App",
        description="My description",
    )

    aiven_client.create_oauth2_client_redirect.assert_called_with(
        "a2313127",
        created_client_id,
        "https://example.com/redirect",
    )

    aiven_client.create_oauth2_client_secret.assert_called_with(
        "a2313127",
        created_client_id,
    )


def test_clickhouse_database_create() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.clickhouse_database_create.return_value = {"message": "created"}
    args = ["service", "clickhouse", "database", "create", "--project=myproj", "myservice", "mydatabase"]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.clickhouse_database_create.assert_called_with(project="myproj", service="myservice", database="mydatabase")


def test_clickhouse_database_delete() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.clickhouse_database_delete.return_value = {"message": "deleting"}
    args = ["service", "clickhouse", "database", "delete", "--project=myproj", "myservice", "mydatabase"]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.clickhouse_database_delete.assert_called_with(project="myproj", service="myservice", database="mydatabase")


def test_clickhouse_database_list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.clickhouse_database_list.return_value = [
        {"name": "mydatabase", "engine": "Replicated", "state": "ok", "tables": []}
    ]
    args = ["service", "clickhouse", "database", "list", "--project=myproj", "myservice"]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.clickhouse_database_list.assert_called_with(project="myproj", service="myservice")


def test_clickhouse_table_list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    tables = [
        {
            "name": "mytable",
            "uuid": str(uuid.UUID(int=0)),
            "engine": "ReplicatedMergeTree",
            "total_rows": 10,
            "total_bytes": 100,
            "state": "ok",
        }
    ]
    aiven_client.clickhouse_database_list.return_value = [
        {"name": "mydatabase", "engine": "Replicated", "state": "ok", "tables": tables}
    ]
    args = ["service", "clickhouse", "table", "list", "--project=myproj", "myservice", "mydatabase"]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.clickhouse_database_list.assert_called_with(project="myproj", service="myservice")


def test_static_ips_list(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.list_static_ip_addresses.return_value = [
        {
            "static_ip_address_id": "".join(random.choices(string.ascii_letters, k=16)).lower(),
            "state": "created",
            "cloud_name": "".join(random.choices(string.ascii_letters, k=10)).lower(),
            "service_name": "null",
            "ip_address": f"10.0.0.{i}",
        }
        for i in range(70)
    ]

    build_aiven_cli(aiven_client).run(args=["static-ip", "list", "--project", "test"])
    stdout, _ = capsys.readouterr()
    assert "10.0.0.0" in stdout
    assert "10.0.0.69" in stdout


def dummy_client_for_vpc_tests(cloud_with_vpc: str | None = None) -> AivenCLI:
    cli = AivenCLI()

    class Client:
        def list_project_vpcs(self, project: str) -> dict:
            if cloud_with_vpc:
                return {"vpcs": [{"cloud_name": cloud_with_vpc}]}
            else:
                return {"vpcs": []}

    cli.client = cast(AivenClient, Client())
    return cli


def test_cloud_has_vpc_user_said_nothing() -> None:
    cli = dummy_client_for_vpc_tests("my-cloud")
    cli.parse_args(["service", "create", "--project=my-name", "--cloud=my-cloud", "--service-type=pg", "service-name"])
    with pytest.raises(UserError) as excinfo:
        cli._get_service_project_vpc_id()
    assert str(excinfo.value).startswith("Cloud my-cloud has a VPC")


def test_cloud_has_vpc_user_said_nothing_and_no_cloud_switch() -> None:
    """When the user does not specify --cloud, we assume an "earlier" cloud will be re-used

    (and that the user is OK with the configuration of that cloud)
    """
    cli = dummy_client_for_vpc_tests("my-cloud")
    cli.parse_args(["service", "create", "--project=my-name", "--service-type=pg", "service-name"])
    vpc_id = cli._get_service_project_vpc_id()
    assert vpc_id is UNDEFINED


def test_cloud_has_vpc_user_said_no_vpc() -> None:
    cli = dummy_client_for_vpc_tests("my-cloud")
    cli.parse_args(
        [
            "service",
            "create",
            "--project=my-name",
            "--cloud=my-cloud",
            "--service-type=pg",
            "--no-project-vpc",
            "service-name",
        ]
    )
    vpc_id = cli._get_service_project_vpc_id()
    assert vpc_id is None


def test_cloud_has_vpc_user_gave_vpc_id() -> None:
    cli = dummy_client_for_vpc_tests("my-cloud")
    cli.parse_args(
        [
            "service",
            "create",
            "--project=my-name",
            "--cloud=my-cloud",
            "--service-type=pg",
            "--project-vpc-id=27",
            "service-name",
        ]
    )
    vpc_id = cli._get_service_project_vpc_id()
    assert vpc_id == "27"


def test_cloud_has_vpc_user_gave_both_switches() -> None:
    cli = dummy_client_for_vpc_tests("my-cloud")
    cli.parse_args(
        [
            "service",
            "create",
            "--project=my-name",
            "--cloud=my-cloud",
            "--service-type=pg",
            "--no-project-vpc",
            "--project-vpc-id=27",
            "service-name",
        ]
    )
    with pytest.raises(UserError) as excinfo:
        cli._get_service_project_vpc_id()
    assert str(excinfo.value).startswith("Only one of --project-vpc-id")


def test_cloud_has_no_vpc_user_said_nothing() -> None:
    cli = dummy_client_for_vpc_tests()
    cli.parse_args(["service", "create", "--project=my-name", "--cloud=my-cloud", "--service-type=pg", "service-name"])
    vpc_id = cli._get_service_project_vpc_id()
    assert vpc_id is UNDEFINED


def test_cloud_has_no_vpc_user_said_no_vpc() -> None:
    cli = dummy_client_for_vpc_tests()
    cli.parse_args(
        [
            "service",
            "create",
            "--project=my-name",
            "--cloud=my-cloud",
            "--service-type=pg",
            "--no-project-vpc",
            "service-name",
        ]
    )
    vpc_id = cli._get_service_project_vpc_id()
    assert vpc_id is None


def test_cloud_has_no_vpc_user_gave_vpc_id() -> None:
    cli = dummy_client_for_vpc_tests()
    cli.parse_args(
        [
            "service",
            "create",
            "--project=my-name",
            "--cloud=my-cloud",
            "--service-type=pg",
            "--project-vpc-id=27",
            "service-name",
        ]
    )
    vpc_id = cli._get_service_project_vpc_id()
    assert vpc_id == "27"


def test_cloud_has_no_vpc_user_gave_both_switches() -> None:
    cli = dummy_client_for_vpc_tests()
    cli.parse_args(
        [
            "service",
            "create",
            "--project=my-name",
            "--cloud=my-cloud",
            "--service-type=pg",
            "--no-project-vpc",
            "--project-vpc-id=27",
            "service-name",
        ]
    )
    with pytest.raises(UserError) as excinfo:
        cli._get_service_project_vpc_id()
    assert str(excinfo.value).startswith("Only one of --project-vpc-id")


def test_get_service_type() -> None:
    cli = AivenCLI()
    cli.parse_args(
        [
            "service",
            "create",
            "--cloud",
            "my-cloud",
            "--service-type",
            "pg",
            "--plan",
            "business-4",
            "service-name",
        ]
    )
    assert cli._get_service_type() == "pg"
    cli = AivenCLI()
    cli.parse_args(
        [
            "service",
            "create",
            "--cloud",
            "my-cloud",
            "--service-type",
            "pg:business-4",
            "service-name",
        ]
    )
    assert cli._get_service_type() == "pg"


def test_get_service_plan() -> None:
    cli = AivenCLI()
    cli.parse_args(
        [
            "service",
            "create",
            "--cloud",
            "my-cloud",
            "--service-type",
            "pg",
            "--plan",
            "business-4",
            "service-name",
        ]
    )
    assert cli._get_plan() == "business-4"
    cli = AivenCLI()
    cli.parse_args(
        [
            "service",
            "create",
            "--cloud",
            "my-cloud",
            "--service-type",
            "pg:business-4",
            "service-name",
        ]
    )
    assert cli._get_plan() == "business-4"
    with pytest.raises(argx.UserError, match="No subscription plan given"):
        cli = AivenCLI()
        cli.parse_args(
            [
                "service",
                "create",
                "--cloud",
                "my-cloud",
                "--service-type",
                "pg",
                "service-name",
            ]
        )
        cli._get_plan()


def test_organizations_list(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)

    aiven_client.get_organizations.return_value = [
        {
            "organization_id": "o2131231",
            "organization_name": "My Org",
            "account_id": "a23123",
            "tier": "business",
            "create_time": "2023-07-13T08:00:45Z",
            "update_time": "2023-07-13T08:00:45Z",
        }
    ]

    build_aiven_cli(aiven_client).run(args=["organization", "list"])
    aiven_client.get_organizations.assert_called_with()

    captured = capsys.readouterr()
    assert "My Org" in captured.out
    assert "business" in captured.out


def test_project_create__parent_id_required() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)

    with pytest.raises(SystemExit) as excinfo:
        build_aiven_cli(aiven_client).run(
            args=[
                "project",
                "create",
                "new-project",
            ]
        )
    assert excinfo.value.code == EXIT_CODE_INVALID_USAGE


def test_project_create__parent_id_requested_correctly(tmp_path: Path) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    account_id = "a1231231"
    project_name = "new-project"

    aiven_client.create_project.return_value = {
        "project_id": "p123123124",
        "project_name": project_name,
        "default_cloud": "my-default-cloud",
        "billing_currency": "USD",
        "vat_id": "",
        "billing_extra_text": "",
    }

    build_aiven_cli(aiven_client, config_dir=tmp_path).run(
        args=[
            "project",
            "create",
            "--parent-id",
            account_id,
            project_name,
        ]
    )
    aiven_client.create_project.assert_called_with(
        account_id=account_id,
        project=project_name,
        billing_group_id=None,
        cloud=None,
        copy_from_project=None,
        tech_emails=None,
        use_source_project_billing_group=False,
    )


def test_project_create__parent_id_as_org_id_requested_correctly(tmp_path: Path) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    organization_id = "org2131231"
    account_id = "a1231231"
    project_name = "new-project-name"

    aiven_client.get_organization.return_value = {
        "organization_id": organization_id,
        "organization_name": "My Org",
        "account_id": account_id,
        "tier": "business",
        "create_time": "2023-07-13T08:00:45Z",
        "update_time": "2023-07-13T08:00:45Z",
    }

    aiven_client.create_project.return_value = {
        "project_id": "p123123124",
        "project_name": project_name,
        "default_cloud": "my-default-cloud",
        "billing_currency": "USD",
        "vat_id": "",
        "billing_extra_text": "",
    }

    build_aiven_cli(aiven_client, config_dir=tmp_path).run(
        args=[
            "project",
            "create",
            "--parent-id",
            organization_id,
            project_name,
        ]
    )
    aiven_client.create_project.assert_called_with(
        account_id=account_id,
        project=project_name,
        billing_group_id=None,
        cloud=None,
        copy_from_project=None,
        tech_emails=None,
        use_source_project_billing_group=False,
    )


def test_project_update__parent_id_requested_correctly() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    account_id = "a1231231"
    project_name = "my-project-name"
    new_project_name = "new-project-name"

    aiven_client.update_project.return_value = {
        "project_id": "p123123124",
        "project_name": new_project_name,
        "default_cloud": "my-default-cloud",
        "billing_currency": "USD",
        "vat_id": "",
        "billing_extra_text": "",
    }

    build_aiven_cli(aiven_client).run(
        args=[
            "project",
            "update",
            "--project",
            project_name,
            "--parent-id",
            account_id,
            "--name",
            new_project_name,
        ]
    )
    aiven_client.update_project.assert_called_with(
        new_project_name=new_project_name,
        account_id=account_id,
        cloud=None,
        project=project_name,
        tech_emails=None,
    )


def test_project_update__parent_id_as_org_id_requested_correctly() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    organization_id = "org2131231"
    account_id = "a1231231"
    project_name = "my-project-name"
    new_project_name = "new-project-name"

    aiven_client.get_organization.return_value = {
        "organization_id": organization_id,
        "organization_name": "My Org",
        "account_id": account_id,
        "tier": "business",
        "create_time": "2023-07-13T08:00:45Z",
        "update_time": "2023-07-13T08:00:45Z",
    }

    aiven_client.update_project.return_value = {
        "project_id": "p123123124",
        "project_name": new_project_name,
        "default_cloud": "my-default-cloud",
        "billing_currency": "USD",
        "vat_id": "",
        "billing_extra_text": "",
    }

    build_aiven_cli(aiven_client).run(
        args=[
            "project",
            "update",
            "--project",
            project_name,
            "--parent-id",
            organization_id,
            "--name",
            new_project_name,
        ]
    )
    aiven_client.update_project.assert_called_with(
        new_project_name=new_project_name,
        account_id=account_id,
        cloud=None,
        project=project_name,
        tech_emails=None,
    )


def test_project_update_rename_without_default_project(tmp_path: Any) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.update_project.return_value = {
        "project_id": "p123123124",
        "project_name": "new-project-name",
        "default_cloud": "my-default-cloud",
        "billing_currency": "USD",
        "vat_id": "",
        "billing_extra_text": "",
    }
    config_path = tmp_path / "aiven-client.json"

    args = ["--config", str(config_path), "project", "update", "--project", "my-project-name", "--name", "new-project-name"]
    assert build_aiven_cli(aiven_client).run(args=args) is None

    assert not config_path.exists()


def test_custom_files_list(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)

    return_value = {
        "custom_files": [
            {
                "create_time": "2023-01-01T00:00:00Z",
                "file_id": "a4d83aaa-35ae-51b4-b500-81e743bfe906",
                "filename": "foo1",
                "filesize": 25,
                "filetype": "synonyms",
                "service_reference": "custom/synonyms/foo1",
                "update_time": "2023-01-01T00:00:00Z",
            }
        ]
    }

    aiven_client.custom_file_list.return_value = return_value

    build_aiven_cli(aiven_client).run(args=["service", "custom-file", "list", "--project", "test", "foo"])
    aiven_client.custom_file_list.assert_called_with(project="test", service="foo")
    captured = capsys.readouterr()
    assert json.loads(captured.out) == return_value


def test_custom_files_get_stdout(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)

    return_value = b"foo => bar"

    aiven_client.custom_file_get.return_value = return_value

    build_aiven_cli(aiven_client).run(
        args=[
            "service",
            "custom-file",
            "get",
            "--project",
            "test",
            "--file_id",
            "a4d83aaa-35ae-51b4-b500-81e743bfe906",
            "--stdout_write",
            "foo",
        ]
    )
    aiven_client.custom_file_get.assert_called_with(
        project="test", service="foo", file_id="a4d83aaa-35ae-51b4-b500-81e743bfe906"
    )
    captured = capsys.readouterr()
    assert captured.out.strip() == return_value.decode("utf-8")


def test_custom_files_get_file(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)

    return_value = b"foo => bar"

    aiven_client.custom_file_get.return_value = return_value
    with tempfile.NamedTemporaryFile(delete=False) as f_temp:
        # Closing file so Windows could let cli open it
        file_name = f_temp.name
    build_aiven_cli(aiven_client).run(
        args=[
            "service",
            "custom-file",
            "get",
            "--project",
            "test",
            "--file_id",
            "a4d83aaa-35ae-51b4-b500-81e743bfe906",
            "--target_filepath",
            file_name,
            "foo",
        ]
    )
    aiven_client.custom_file_get.assert_called_with(
        project="test", service="foo", file_id="a4d83aaa-35ae-51b4-b500-81e743bfe906"
    )
    captured = capsys.readouterr()
    assert captured.out.strip() == ""
    with open(file_name, "rb") as f:
        assert f.read() == return_value


def test_custom_files_get_both(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)

    return_value = b"foo => bar"

    aiven_client.custom_file_get.return_value = return_value
    with tempfile.NamedTemporaryFile(delete=False) as f:
        # Closing file so Windows could let cli open it
        file_name = f.name
    build_aiven_cli(aiven_client).run(
        args=[
            "service",
            "custom-file",
            "get",
            "--project",
            "test",
            "--file_id",
            "a4d83aaa-35ae-51b4-b500-81e743bfe906",
            "--target_filepath",
            file_name,
            "--stdout_write",
            "foo",
        ]
    )
    aiven_client.custom_file_get.assert_called_with(
        project="test", service="foo", file_id="a4d83aaa-35ae-51b4-b500-81e743bfe906"
    )
    captured = capsys.readouterr()
    assert captured.out.strip() == return_value.decode("utf-8")
    with open(file_name, "rb") as f:
        assert f.read() == return_value


def test_custom_files_get_none(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)

    return_value = b"foo => bar"

    aiven_client.custom_file_get.return_value = return_value
    aiven_cli = build_aiven_cli(aiven_client)
    aiven_cli.run(
        args=[
            "service",
            "custom-file",
            "get",
            "--project",
            "test",
            "--file_id",
            "a4d83aaa-35ae-51b4-b500-81e743bfe906",
            "foo",
        ]
    )
    aiven_client.custom_file_get.assert_not_called()
    captured = capsys.readouterr()
    assert captured.out.strip() == ""
    with pytest.raises(argx.UserError):
        aiven_cli.service__custom_file__get()


def test_custom_files_upload(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)

    return_value = {
        "file_id": "d19878d5-2726-5773-81cb-ff61562c892c",
        "message": "created",
        "service_reference": "custom/synonyms/foo2",
    }

    aiven_client.custom_file_upload.return_value = return_value
    with tempfile.NamedTemporaryFile(delete=False) as f:
        # Closing file so Windows could let cli open it
        file_name = f.name
    build_aiven_cli(aiven_client).run(
        args=[
            "service",
            "custom-file",
            "upload",
            "--project",
            "test",
            "--file_path",
            file_name,
            "--file_type",
            "synonyms",
            "--file_name",
            "foo2",
            "foo",
        ]
    )
    # Can't check args as the file is reopened
    aiven_client.custom_file_upload.assert_called_once()
    captured = capsys.readouterr()
    assert json.loads(captured.out.strip()) == return_value


def test_custom_files_update(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)

    return_value = {
        "file_id": "d19878d5-2726-5773-81cb-ff61562c892c",
        "message": "updated",
        "service_reference": "custom/synonyms/foo2",
    }

    aiven_client.custom_file_update.return_value = return_value
    with tempfile.NamedTemporaryFile(delete=False) as f:
        # Closing file so Windows could let cli open it
        file_name = f.name
    build_aiven_cli(aiven_client).run(
        args=[
            "service",
            "custom-file",
            "update",
            "--project",
            "test",
            "--file_path",
            file_name,
            "--file_id",
            "d19878d5-2726-5773-81cb-ff61562c892c",
            "foo",
        ]
    )
    # Can't check args as the file is reopened
    aiven_client.custom_file_update.assert_called_once()
    captured = capsys.readouterr()
    assert json.loads(captured.out.strip()) == return_value


def test_byoc_create() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.byoc_create.return_value = {
        "custom_cloud_environment": {
            "cloud_provider": "aws",
            "cloud_region": "eu-north-1",
            "contact_emails": [],
            "custom_cloud_environment_id": "d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
            "deployment_model": "standard",
            "reserved_cidr": "10.1.0.0/20",
            "display_name": "My Byoc Cloud",
            "state": "draft",
        }
    }
    args = [
        "byoc",
        "create",
        "--organization-id=org123456789a",
        "--deployment-model=standard",
        "--cloud-provider=aws",
        "--cloud-region=eu-north-1",
        "--reserved-cidr=10.1.0.0/20",
        "--display-name=My Byoc Cloud",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.byoc_create.assert_called_once_with(
        organization_id="org123456789a",
        deployment_model="standard",
        cloud_provider="aws",
        cloud_region="eu-north-1",
        reserved_cidr="10.1.0.0/20",
        display_name="My Byoc Cloud",
    )


def test_byoc_update() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.byoc_update.return_value = {
        "custom_cloud_environment": {
            "cloud_provider": "aws",
            "cloud_region": "eu-west-2",
            "contact_emails": [],
            "custom_cloud_environment_id": "d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
            "deployment_model": "standard",
            "reserved_cidr": "10.1.0.0/24",
            "display_name": "Another name",
            "state": "draft",
        }
    }
    args = [
        "byoc",
        "update",
        "--organization-id=org123456789a",
        "--byoc-id=d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
        "--cloud-region=eu-west-2",
        "--reserved-cidr=10.1.0.0/24",
        "--display-name=Another name",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.byoc_update.assert_called_once_with(
        organization_id="org123456789a",
        byoc_id="d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
        deployment_model=None,
        cloud_provider=None,
        cloud_region="eu-west-2",
        reserved_cidr="10.1.0.0/24",
        display_name="Another name",
        contact_emails=None,
        tags=None,
    )


def test_byoc_update_contact_emails() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.byoc_update.return_value = {
        "custom_cloud_environment": {
            "cloud_provider": "aws",
            "cloud_region": "eu-west-2",
            "contact_emails": [
                {"email": "admin@example.com", "real_name": "John Doe", "role": "Admin"},
                {"email": "ops@example.com", "real_name": "Jane Smith", "role": "Operator"},
            ],
            "custom_cloud_environment_id": "d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
            "deployment_model": "standard",
            "reserved_cidr": "10.1.0.0/24",
            "display_name": "My Cloud",
            "state": "draft",
        }
    }
    args = [
        "byoc",
        "update",
        "--organization-id=org123456789a",
        "--byoc-id=d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
        '--contact-email=email="admin@example.com",real_name="John Doe",role="Admin"',
        '--contact-email=email="ops@example.com",real_name="Jane Smith",role="Operator"',
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.byoc_update.assert_called_once_with(
        organization_id="org123456789a",
        byoc_id="d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
        deployment_model=None,
        cloud_provider=None,
        cloud_region=None,
        reserved_cidr=None,
        display_name=None,
        contact_emails=[
            {"email": "admin@example.com", "real_name": "John Doe", "role": "Admin"},
            {"email": "ops@example.com", "real_name": "Jane Smith", "role": "Operator"},
        ],
        tags=None,
    )


@pytest.mark.parametrize(
    "provider,region,byoc_account_id,azure_tenant_id",
    [
        ("aws", "eu-west-2", "arn:aws:iam::123456789012:role/role-name", None),
        (
            "google",
            "europe-north1",
            "projects/aiven-test-byoa/serviceAccounts/aiven-cce4bafaf95155@aiven-test-byoa.iam.gserviceaccount.com",
            None,
        ),
        (
            "azure",
            "westeurope",
            "12345678-1234-1234-1234-123456789abc",
            "87654321-4321-4321-4321-cba987654321",
        ),
    ],
)
def test_byoc_provision(provider: str, region: str, byoc_account_id: str, azure_tenant_id: str | None) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.byoc_provision.return_value = {
        "custom_cloud_environment": {
            "cloud_provider": provider,
            "cloud_region": region,
            "contact_emails": [],
            "custom_cloud_environment_id": "d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
            "deployment_model": "standard",
            "reserved_cidr": "10.1.0.0/24",
            "display_name": "Another name",
            "state": "creating",
        }
    }
    byoc_account_id_args = {
        "aws": ["--aws-iam-role-arn"],
        "azure": ["--azure-subscription-id", "--azure-tenant-id"],
        "google": ["--google-privilege-bearing-service-account-id"],
    }
    args = [
        "byoc",
        "provision",
        "--organization-id=org123456789a",
        "--byoc-id=d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
    ]
    if provider == "azure":
        args.extend(
            [
                f"--azure-subscription-id={byoc_account_id}",
                f"--azure-tenant-id={azure_tenant_id}",
            ]
        )
    else:
        args.append(f"{byoc_account_id_args[provider][0]}={byoc_account_id}")
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.byoc_provision.assert_called_once_with(
        organization_id="org123456789a",
        byoc_id="d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
        aws_iam_role_arn=byoc_account_id if provider == "aws" else None,
        azure_subscription_id=byoc_account_id if provider == "azure" else None,
        azure_tenant_id=azure_tenant_id if provider == "azure" else None,
        google_privilege_bearing_service_account_id=byoc_account_id if provider == "google" else None,
    )


def test_byoc_provision_args() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    args = [
        "byoc",
        "provision",
        "--organization-id=org123456789a",
        "--byoc-id=d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
        "--aws-iam-role-arn=arn:aws:iam::123456789012:role/role-name",
        (
            "--google-privilege-bearing-service-account-id="
            "projects/aiven-test-byoa/serviceAccounts/aiven-cce4bafaf95155@aiven-test-byoa.iam.gserviceaccount.com"
        ),
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.byoc_provision.assert_not_called()


def test_byoc_provision_azure_args_must_be_paired() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    args = [
        "byoc",
        "provision",
        "--organization-id=org123456789a",
        "--byoc-id=d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
        "--azure-subscription-id=12345678-1234-1234-1234-123456789abc",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.byoc_provision.assert_not_called()


def test_byoc_terraform_get_vars() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.byoc_terraform_get_vars.return_value = "byoc_name = test"
    args = [
        "byoc",
        "template",
        "terraform",
        "get-vars",
        "--organization-id=org123456789a",
        "--byoc-id=d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.byoc_terraform_get_vars.assert_called_once_with(
        organization_id="org123456789a",
        byoc_id="d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
    )


@pytest.mark.parametrize("force", (False, True))
def test_byoc_delete(force: bool) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.byoc_delete.return_value = {"message": "deleting"}
    args = [
        "byoc",
        "delete",
        "--organization-id=org123456789a",
        "--byoc-id=d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
    ]
    if force:
        args.append("--force")
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.byoc_delete.assert_called_once_with(
        organization_id="org123456789a",
        byoc_id="d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
        force=force,
    )


def test_add_prefix_to_keys() -> None:
    prefix = "byoc_resource_tag:"
    tags = {
        "key_1": "value_1",
        "key_2": "",
        "key_3": None,
        "byoc_resource_tag:key_4": "value_4",
        "key_5": "byoc_resource_tag:keep-the-whole-value-5",
    }
    expected_output = {
        "byoc_resource_tag:key_1": "value_1",
        "byoc_resource_tag:key_2": "",
        "byoc_resource_tag:key_3": None,
        "byoc_resource_tag:byoc_resource_tag:key_4": "value_4",
        "byoc_resource_tag:key_5": "byoc_resource_tag:keep-the-whole-value-5",
    }
    output = AivenCLI.add_prefix_to_keys(prefix, tags)
    assert output == expected_output


def test_remove_prefix_from_keys() -> None:
    prefix = "byoc_resource_tag:"
    tags = {
        "byoc_resource_tag:key_1": "value_1",
        "byoc_resource_tag:key_2": "",
        "byoc_resource_tag:byoc_resource_tag:key_3": "value_3",
        "key_4": "value_4",
        "byoc_resource_tag:key_5": "byoc_resource_tag:keep-the-whole-value-5",
    }
    expected_output = {
        "key_1": "value_1",
        "key_2": "",
        "byoc_resource_tag:key_3": "value_3",
        "key_4": "value_4",
        "key_5": "byoc_resource_tag:keep-the-whole-value-5",
    }
    output = AivenCLI.remove_prefix_from_keys(prefix, tags)
    assert output == expected_output


def test_byoc_tags_list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.list_byoc_tags.return_value = {
        "tags": {
            "byoc_resource_tag:key_1": "value_1",
            "byoc_resource_tag:key_2": "",
            "byoc_resource_tag:key_3": "value_3",
            "byoc_resource_tag:key_4": "",
            "byoc_resource_tag:key_5": "byoc_resource_tag:keep-the-whole-value-5",
        },
    }
    args = [
        "byoc",
        "tags",
        "list",
        "--organization-id=org123456789a",
        "--byoc-id=d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.list_byoc_tags.assert_called_once_with(
        organization_id="org123456789a",
        byoc_id="d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
    )


def test_byoc_tags_update() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.update_byoc_tags.return_value = {"message": "tags updated"}
    args = [
        "byoc",
        "tags",
        "update",
        "--organization-id=org123456789a",
        "--byoc-id=d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
        "--add-tag",
        "key_1=value_1",
        "--add-tag",
        "key_2=",
        "--remove-tag",
        "key_3",
        "--remove-tag",
        "byoc_resource_tag:key_4",
        "--add-tag",
        "key_5=byoc_resource_tag:keep-the-whole-value-5",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.update_byoc_tags.assert_called_once_with(
        organization_id="org123456789a",
        byoc_id="d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
        tag_updates={
            "byoc_resource_tag:key_1": "value_1",
            "byoc_resource_tag:key_2": "",
            "byoc_resource_tag:key_3": None,
            "byoc_resource_tag:byoc_resource_tag:key_4": None,
            "byoc_resource_tag:key_5": "byoc_resource_tag:keep-the-whole-value-5",
        },
    )


def test_byoc_tags_replace() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.replace_byoc_tags.return_value = {"message": "tags updated"}
    args = [
        "byoc",
        "tags",
        "replace",
        "--organization-id=org123456789a",
        "--byoc-id=d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
        "--tag",
        "key_1=value_1",
        "--tag",
        "key_2=",
        "--tag",
        "byoc_resource_tag:key_3=byoc_resource_tag:keep-the-whole-value-3",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.replace_byoc_tags.assert_called_once_with(
        organization_id="org123456789a",
        byoc_id="d6a490ad-f43d-49d8-b3e5-45bc5dbfb387",
        tags={
            "byoc_resource_tag:key_1": "value_1",
            "byoc_resource_tag:key_2": "",
            "byoc_resource_tag:byoc_resource_tag:key_3": "byoc_resource_tag:keep-the-whole-value-3",
        },
    )


@pytest.mark.parametrize(
    "res_arg,res_type,res_name",
    [
        ("--topic", "Topic", "TopicABC"),
        ("--group", "Group", "GroupDEF"),
        ("--cluster", "Cluster", "kafka-cluster"),
        ("--transactional-id", "TransactionalId", "Id123"),
    ],
)
def test_service__kafka_acl_add_resource(res_arg: str, res_type: str, res_name: str) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.service_kafka_native_acl_add.return_value = {"message": "added"}
    args = [
        "service",
        "kafka-acl-add",
        "kafka-1",
        "--project=project1",
        "--principal=User:alice",
        "--operation=Describe",
    ]
    if res_arg == "--cluster":
        args.append(f"{res_arg}")
    else:
        args.append(f"{res_arg}={res_name}")
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.service_kafka_native_acl_add.assert_called_once_with(
        project="project1",
        service="kafka-1",
        principal="User:alice",
        host="*",
        resource_name=res_name,
        resource_type=res_type,
        resource_pattern_type="LITERAL",
        operation="Describe",
        permission_type="ALLOW",
    )


@pytest.mark.parametrize("deny", [True, False])
def test_service__kafka_acl_add_allow_deny(deny: bool) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.service_kafka_native_acl_add.return_value = {"message": "added"}
    args = [
        "service",
        "kafka-acl-add",
        "kafka-1",
        "--project=project1",
        "--principal=User:alice",
        "--operation=Describe",
        "--topic=TopicABC",
    ]
    if deny:
        args.append("--deny")
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.service_kafka_native_acl_add.assert_called_once_with(
        project="project1",
        service="kafka-1",
        principal="User:alice",
        host="*",
        resource_name="TopicABC",
        resource_type="Topic",
        resource_pattern_type="LITERAL",
        operation="Describe",
        permission_type="DENY" if deny else "ALLOW",
    )


@pytest.mark.parametrize("prefixed", [True, False])
def test_service__kafka_acl_add_prefixed(prefixed: bool) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.service_kafka_native_acl_add.return_value = {"message": "added"}
    args = [
        "service",
        "kafka-acl-add",
        "kafka-1",
        "--project=project1",
        "--principal=User:alice",
        "--operation=Describe",
        "--topic=TopicABC",
    ]
    if prefixed:
        args.append("--resource-pattern-type=PREFIXED")
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.service_kafka_native_acl_add.assert_called_once_with(
        project="project1",
        service="kafka-1",
        principal="User:alice",
        host="*",
        resource_name="TopicABC",
        resource_type="Topic",
        resource_pattern_type="PREFIXED" if prefixed else "LITERAL",
        operation="Describe",
        permission_type="ALLOW",
    )


def test_service__kafka_acl_list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.service_kafka_native_acl_list.return_value = {"kafka_acl": []}
    args = [
        "service",
        "kafka-acl-list",
        "kafka-1",
        "--project=project1",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.service_kafka_native_acl_list.assert_called_once_with(
        project="project1",
        service="kafka-1",
    )


def test_service__kafka_acl_delete() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.service_kafka_native_acl_delete.return_value = {"message": "added"}
    args = [
        "service",
        "kafka-acl-delete",
        "kafka-1",
        "acl4f549bfee6a",
        "--project=project1",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.service_kafka_native_acl_delete.assert_called_once_with(
        project="project1",
        service="kafka-1",
        acl_id="acl4f549bfee6a",
    )


def test_service__quota__create() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.create_service_kafka_quota.return_value = {"message": "created"}
    args = [
        "service",
        "quota",
        "create",
        "kafka-1",
        "--project=project1",
        "--client-id=my-client",
        "--user=alice",
        "--consumer-byte-rate=1048576",
        "--producer-byte-rate=1048576",
        "--request-percentage=25",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.create_service_kafka_quota.assert_called_once_with(
        project="project1",
        service="kafka-1",
        client_id="my-client",
        user="alice",
        consumer_byte_rate=1048576.0,
        producer_byte_rate=1048576.0,
        request_percentage=25.0,
    )


def test_service__quota__create_minimal() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.create_service_kafka_quota.return_value = {"message": "created"}
    args = [
        "service",
        "quota",
        "create",
        "kafka-1",
        "--project=project1",
        "--user=alice",
        "--consumer-byte-rate=1048576",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.create_service_kafka_quota.assert_called_once_with(
        project="project1",
        service="kafka-1",
        client_id=None,
        user="alice",
        consumer_byte_rate=1048576.0,
        producer_byte_rate=None,
        request_percentage=None,
    )


def test_service__quota__create_requires_client_id_or_user() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_cli = build_aiven_cli(aiven_client)
    aiven_cli.parse_args(["service", "quota", "create", "kafka-1", "--project=project1", "--consumer-byte-rate=1048576"])
    with pytest.raises(argx.UserError, match="At least one of --client-id or --user must be specified"):
        aiven_cli.service__quota__create()


def test_service__quota__create_requires_quota_param() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_cli = build_aiven_cli(aiven_client)
    aiven_cli.parse_args(["service", "quota", "create", "kafka-1", "--project=project1", "--user=alice"])
    with pytest.raises(argx.UserError, match="At least one of --consumer-byte-rate"):
        aiven_cli.service__quota__create()


def test_service__quota__delete() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.delete_service_kafka_quota.return_value = {"message": "deleted"}
    args = [
        "service",
        "quota",
        "delete",
        "kafka-1",
        "--project=project1",
        "--client-id=my-client",
        "--user=alice",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.delete_service_kafka_quota.assert_called_once_with(
        project="project1",
        service="kafka-1",
        client_id="my-client",
        user="alice",
    )


def test_service__quota__delete_requires_client_id_or_user() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_cli = build_aiven_cli(aiven_client)
    aiven_cli.parse_args(["service", "quota", "delete", "kafka-1", "--project=project1"])
    with pytest.raises(argx.UserError, match="At least one of --client-id or --user must be specified"):
        aiven_cli.service__quota__delete()


def test_service__quota__list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.list_service_kafka_quotas.return_value = {
        "quotas": [
            {
                "client-id": "my-client",
                "user": "alice",
                "consumer_byte_rate": 1048576,
                "producer_byte_rate": 1048576,
                "request_percentage": 25,
            }
        ]
    }
    args = [
        "service",
        "quota",
        "list",
        "kafka-1",
        "--project=project1",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.list_service_kafka_quotas.assert_called_once_with(
        project="project1",
        service="kafka-1",
    )


def test_service__quota__describe() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.describe_service_kafka_quota.return_value = {
        "quota": {
            "client-id": "my-client",
            "user": "alice",
            "consumer_byte_rate": 1048576,
            "producer_byte_rate": 1048576,
            "request_percentage": 25,
        }
    }
    args = [
        "service",
        "quota",
        "describe",
        "kafka-1",
        "--project=project1",
        "--client-id=my-client",
        "--user=alice",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.describe_service_kafka_quota.assert_called_once_with(
        project="project1",
        service="kafka-1",
        client_id="my-client",
        user="alice",
    )


def test_service__quota__describe_requires_client_id_or_user() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_cli = build_aiven_cli(aiven_client)
    aiven_cli.parse_args(["service", "quota", "describe", "kafka-1", "--project=project1"])
    with pytest.raises(argx.UserError, match="At least one of --client-id or --user must be specified"):
        aiven_cli.service__quota__describe()


def test_service__privatelink__aws__refresh() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.refresh_service_privatelink_aws.return_value = {"message": "refreshed"}
    args = [
        "service",
        "privatelink",
        "aws",
        "refresh",
        "--project",
        "new-project-name",
        "kafka-2921638b",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.refresh_service_privatelink_aws.assert_called_once_with(
        project="new-project-name",
        service="kafka-2921638b",
    )


ORGANIZATION_VPC = {
    "clouds": [{"cloud_name": "google-europe-west2", "network_cidr": "10.1.0.0/24"}],
    "create_time": "2025-03-13T12:08:26Z",
    "organization_id": "org4f9ed964ba9",
    "organization_vpc_id": "58e00a73-61c7-470d-b140-ace64c21a417",
    "peering_connections": [],
    "pending_build_only_peering_connections": None,
    "state": "APPROVED",
    "update_time": "2025-03-13T12:24:34Z",
}
ORGANIZATION_VPC_PEERING_CONNECTION: dict[str, Any] = {
    "create_time": "2025-03-13T12:41:24Z",
    "peer_azure_app_id": None,
    "peer_azure_tenant_id": None,
    "peer_cloud_account": "peer-account",
    "peer_region": None,
    "peer_resource_group": None,
    "peer_vpc": "peer-vpc",
    "peering_connection_id": "peering-connection-id",
    "state": "PENDING_PEER",
    "state_info": {},
    "update_time": "2025-03-13T12:57:19Z",
    "user_peer_network_cidrs": [],
    "vpc_peering_connection_type": "peering",
}


def test_organization_vpc_create() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.create_organization_vpc.return_value = ORGANIZATION_VPC
    args = [
        "organization",
        "vpc",
        "create",
        "--organization-id",
        "org4f9ed964ba9",
        "--cloud",
        "google-europe-west2",
        "--network-cidr",
        "10.1.0.0/24",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.create_organization_vpc.assert_called_once_with(
        organization_id="org4f9ed964ba9", cloud="google-europe-west2", network_cidr="10.1.0.0/24", peering_connections=[]
    )


def test_organization_vpc_get() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.get_organization_vpc.return_value = ORGANIZATION_VPC
    args = [
        "organization",
        "vpc",
        "get",
        "--organization-id",
        "org4f9ed964ba9",
        "--organization-vpc-id",
        "58e00a73-61c7-470d-b140-ace64c21a417",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.get_organization_vpc.assert_called_once_with(
        organization_id="org4f9ed964ba9", organization_vpc_id="58e00a73-61c7-470d-b140-ace64c21a417"
    )


def test_organization_vpc_list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.list_organization_vpcs.return_value = {"vpcs": [ORGANIZATION_VPC]}
    args = [
        "organization",
        "vpc",
        "list",
        "--organization-id",
        "org4f9ed964ba9",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.list_organization_vpcs.assert_called_once_with(organization_id="org4f9ed964ba9")


def test_organization_vpc_delete() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.delete_organization_vpc.return_value = {
        **ORGANIZATION_VPC,
        "state": "DELETING",
    }
    args = [
        "organization",
        "vpc",
        "delete",
        "--organization-id",
        "org4f9ed964ba9",
        "--organization-vpc-id",
        "58e00a73-61c7-470d-b140-ace64c21a417",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.delete_organization_vpc.assert_called_once_with(
        organization_id="org4f9ed964ba9", organization_vpc_id="58e00a73-61c7-470d-b140-ace64c21a417"
    )


def test_organization_vpc_peering_connection_create() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.organization_vpc_peering_connection_create.return_value = ORGANIZATION_VPC_PEERING_CONNECTION
    args = [
        "organization",
        "vpc",
        "peering-connection",
        "create",
        "--organization-id",
        "org4f9ed964ba9",
        "--organization-vpc-id",
        "58e00a73-61c7-470d-b140-ace64c21a417",
        "--peer-cloud-account",
        "peer-account",
        "--peer-vpc",
        "peer-vpc",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.organization_vpc_peering_connection_create.assert_called_once_with(
        organization_id="org4f9ed964ba9",
        vpc_id="58e00a73-61c7-470d-b140-ace64c21a417",
        peer_cloud_account="peer-account",
        peer_vpc="peer-vpc",
        peer_region=None,
        peer_resource_group=None,
        peer_azure_app_id=None,
        peer_azure_tenant_id=None,
    )


def test_organization_vpc_peering_connection_delete() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.organization_vpc_peering_connection_delete.return_value = {
        **ORGANIZATION_VPC_PEERING_CONNECTION,
        "state": "DELETING",
    }
    args = [
        "organization",
        "vpc",
        "peering-connection",
        "delete",
        "--organization-id",
        "org4f9ed964ba9",
        "--organization-vpc-id",
        "58e00a73-61c7-470d-b140-ace64c21a417",
        "--peering-connection-id",
        "peering-connection-id",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.organization_vpc_peering_connection_delete.assert_called_once_with(
        organization_id="org4f9ed964ba9",
        vpc_id="58e00a73-61c7-470d-b140-ace64c21a417",
        peering_connection_id="peering-connection-id",
    )


def test_organization_vpc_peering_connection_refresh() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.organization_vpc_peering_connections_refresh.return_value = {
        **ORGANIZATION_VPC,
        "peering_connections": [ORGANIZATION_VPC_PEERING_CONNECTION],
        "pending_build_only_peering_connections": "2025-03-13T13:00:00Z",
    }
    args = [
        "organization",
        "vpc",
        "peering-connection",
        "refresh",
        "--organization-id",
        "org4f9ed964ba9",
        "--organization-vpc-id",
        "58e00a73-61c7-470d-b140-ace64c21a417",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.organization_vpc_peering_connections_refresh.assert_called_once_with(
        organization_id="org4f9ed964ba9",
        vpc_id="58e00a73-61c7-470d-b140-ace64c21a417",
    )


def test_project_vpc_azure_virtual_hub_connection_create() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.create_project_vpc_azure_virtual_hub_connection.return_value = {
        "hub_subscription_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "virtual_hub_name": "customer-hub",
        "state": "APPROVED",
    }
    args = [
        "vpc",
        "azure-virtual-hub-connection",
        "create",
        "--project",
        "proj",
        "--project-vpc-id",
        "58e00a73-61c7-470d-b140-ace64c21a417",
        "--hub-subscription-id",
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "--hub-resource-group-name",
        "hub-rg",
        "--virtual-hub-name",
        "customer-hub",
        "--hub-tenant-id",
        "11111111-1111-1111-1111-111111111111",
        "--enable-internet-security",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.create_project_vpc_azure_virtual_hub_connection.assert_called_once_with(
        project="proj",
        project_vpc_id="58e00a73-61c7-470d-b140-ace64c21a417",
        hub_subscription_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        hub_resource_group_name="hub-rg",
        virtual_hub_name="customer-hub",
        hub_tenant_id="11111111-1111-1111-1111-111111111111",
        connection_name=None,
        enable_internet_security=True,
    )


def test_organization_vpc_azure_virtual_hub_connection_create() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.create_organization_vpc_azure_virtual_hub_connection.return_value = {
        "hub_subscription_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "virtual_hub_name": "customer-hub",
        "state": "APPROVED",
    }
    args = [
        "organization",
        "vpc",
        "azure-virtual-hub-connection",
        "create",
        "--organization-id",
        "org4f9ed964ba9",
        "--organization-vpc-id",
        "58e00a73-61c7-470d-b140-ace64c21a417",
        "--hub-subscription-id",
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "--hub-resource-group-name",
        "hub-rg",
        "--virtual-hub-name",
        "customer-hub",
        "--hub-tenant-id",
        "11111111-1111-1111-1111-111111111111",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.create_organization_vpc_azure_virtual_hub_connection.assert_called_once_with(
        organization_id="org4f9ed964ba9",
        organization_vpc_id="58e00a73-61c7-470d-b140-ace64c21a417",
        hub_subscription_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        hub_resource_group_name="hub-rg",
        virtual_hub_name="customer-hub",
        hub_tenant_id="11111111-1111-1111-1111-111111111111",
        connection_name=None,
        enable_internet_security=False,
    )


def test_project_vpc_peering_connection_refresh() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.refresh_project_vpc_peering_connections.return_value = {
        "peering_connections": [
            {
                "peer_cloud_account": "peer-account",
                "peer_resource_group": None,
                "peer_vpc": "peer-vpc",
                "peer_region": None,
                "state": "PENDING_PEER",
            }
        ],
        "pending_build_only_peering_connections": "2025-03-13T13:00:00Z",
        "state": "ACTIVE",
    }
    args = [
        "vpc",
        "peering-connection",
        "refresh",
        "--project",
        "testproject",
        "--project-vpc-id",
        "58e00a73-61c7-470d-b140-ace64c21a417",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.refresh_project_vpc_peering_connections.assert_called_once_with(
        project="testproject",
        project_vpc_id="58e00a73-61c7-470d-b140-ace64c21a417",
    )


def test_organization_vpc_peering_connection_list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.get_organization_vpc.return_value = {
        **ORGANIZATION_VPC,
        "state": "ACTIVE",
        "peering_connections": [ORGANIZATION_VPC_PEERING_CONNECTION],
    }
    args = [
        "organization",
        "vpc",
        "peering-connection",
        "list",
        "--organization-id",
        "org4f9ed964ba9",
        "--organization-vpc-id",
        "58e00a73-61c7-470d-b140-ace64c21a417",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.get_organization_vpc.assert_called_once_with(
        organization_id="org4f9ed964ba9",
        organization_vpc_id="58e00a73-61c7-470d-b140-ace64c21a417",
    )


def test_organization_vpc_clouds__list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.organization_vpc_clouds_list.return_value = []
    args = [
        "organization",
        "vpc",
        "clouds",
        "list",
        "--organization-id",
        "org4f9ed964ba9",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.organization_vpc_clouds_list.assert_called_once_with(organization_id="org4f9ed964ba9")


def test_organization_vpc_peering_connection_user_peer_network_cidrs_add() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.organization_vpc_user_peer_network_cidrs_update.return_value = None
    args = [
        "organization",
        "vpc",
        "peering-connection",
        "user-peer-network-cidrs",
        "add",
        "--organization-id",
        "org4f9ed964ba9",
        "--organization-vpc-id",
        "58e00a73-61c7-470d-b140-ace64c21a417",
        "--peer-cloud-account",
        "123456789012",
        "--peer-vpc",
        "vpc-2f09a348",
        "11.0.0.0/24",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.organization_vpc_user_peer_network_cidrs_update.assert_called_once_with(
        organization_id="org4f9ed964ba9",
        organization_vpc_id="58e00a73-61c7-470d-b140-ace64c21a417",
        add=[
            {
                "peer_cloud_account": "123456789012",
                "peer_vpc": "vpc-2f09a348",
                "cidr": "11.0.0.0/24",
            }
        ],
    )


def test_organization_vpc_peering_connection_user_peer_network_cidrs_delete() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.organization_vpc_user_peer_network_cidrs_update.return_value = None
    args = [
        "organization",
        "vpc",
        "peering-connection",
        "user-peer-network-cidrs",
        "delete",
        "--organization-id",
        "org4f9ed964ba9",
        "--organization-vpc-id",
        "58e00a73-61c7-470d-b140-ace64c21a417",
        "11.0.0.0/24",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.organization_vpc_user_peer_network_cidrs_update.assert_called_once_with(
        organization_id="org4f9ed964ba9",
        organization_vpc_id="58e00a73-61c7-470d-b140-ace64c21a417",
        delete=["11.0.0.0/24"],
    )


def test_application_user_create() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.create_application_user.return_value = {
        "is_super_admin": False,
        "name": "app-user",
        "user_email": "app-user@example.com",
        "user_id": "app-user-id",
    }
    args = [
        "application-user",
        "create",
        "--organization-id=org123456789a",
        "--name=app-user",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.create_application_user.assert_called_once_with(
        organization_id="org123456789a",
        name="app-user",
    )


def test_application_user_list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.list_application_users.return_value = {
        "application_users": [
            {
                "is_super_admin": False,
                "name": "app-user",
                "user_email": "app-user@example.com",
                "user_id": "app-user-id",
            },
            {
                "is_super_admin": False,
                "name": "another-app-user",
                "user_email": "another-app-user@example.com",
                "user_id": "another-app-user-id",
            },
        ]
    }
    args = [
        "application-user",
        "list",
        "--organization-id=org123456789a",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.list_application_users.assert_called_once_with(
        organization_id="org123456789a",
    )


def test_application_user_info() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.get_application_user.return_value = {
        "is_super_admin": False,
        "name": "app-user",
        "user_email": "app-user@example.com",
        "user_id": "app-user-id",
    }
    args = [
        "application-user",
        "info",
        "--organization-id=org123456789a",
        "app-user-id",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.get_application_user.assert_called_once_with(
        organization_id="org123456789a",
        user_id="app-user-id",
    )


def test_application_user_update() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.update_application_user.return_value = {
        "is_super_admin": False,
        "name": "updated-app-user",
        "user_email": "app-user@example.com",
        "user_id": "app-user-id",
    }
    args = [
        "application-user",
        "update",
        "--organization-id=org123456789a",
        "--name=updated-app-user",
        "app-user-id",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.update_application_user.assert_called_once_with(
        organization_id="org123456789a",
        user_id="app-user-id",
        name="updated-app-user",
    )


def test_application_user_delete() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    args = [
        "application-user",
        "delete",
        "--organization-id=org123456789a",
        "app-user-id",
        "--force",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.delete_application_user.assert_called_once_with(
        organization_id="org123456789a",
        user_id="app-user-id",
    )


def test_permissions_set() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.list_permissions.return_value = [
        {
            "create_time": "2023-10-01T12:00:00Z",
            "permissions": ["organization:billing:read"],
            "principal_id": "app-user-id",
            "principal_type": "user",
            "update_time": "2023-10-01T12:30:00Z",
        },
    ]
    args = [
        "permissions",
        "set",
        "--organization-id=org123456789a",
        "--resource-type=organization",
        "--principal-id=app-user-id",
        "--principal-type=user",
        "--permission=role:organization:admin",
    ]
    with mock.patch("builtins.input", return_value="y"):
        build_aiven_cli(aiven_client).run(args=args)
    aiven_client.list_permissions.assert_called_once_with(
        organization_id="org123456789a",
        resource_type="organization",
        resource_id="org123456789a",
    )
    aiven_client.update_permissions.assert_called_once_with(
        organization_id="org123456789a",
        resource_type="organization",
        resource_id="org123456789a",
        principal_id="app-user-id",
        principal_type="user",
        permissions=["role:organization:admin"],
    )


def test_permissions_list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.list_permissions.return_value = [
        {
            "create_time": "2023-10-01T12:00:00Z",
            "permissions": ["role:organization:admin"],
            "principal_id": "app-user-id",
            "principal_type": "user",
            "update_time": "2023-10-01T12:30:00Z",
        },
    ]
    args = [
        "permissions",
        "list",
        "--organization-id=org123456789a",
        "--resource-type=organization",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.list_permissions.assert_called_once_with(
        organization_id="org123456789a",
        resource_type="organization",
        resource_id="org123456789a",
    )


def test_permissions_list_with_filter(capsys: pytest.CaptureFixture) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.list_permissions.return_value = [
        {
            "create_time": "2023-10-01T12:00:00Z",
            "permissions": ["role:organization:admin"],
            "principal_id": "app-user-id",
            "principal_type": "user",
            "update_time": "2023-10-01T12:30:00Z",
        },
        {
            "create_time": "2023-10-01T12:00:00Z",
            "permissions": ["role:organization:admin"],
            "principal_id": "admin-group",
            "principal_type": "user_group",
            "update_time": "2023-10-01T12:30:00Z",
        },
    ]
    args = [
        "permissions",
        "list",
        "--organization-id=org123456789a",
        "--resource-type=organization",
        "--principal-id=app-user-id",
        "--principal-type=user",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    captured = capsys.readouterr()
    assert "app-user-id" in captured.out
    assert "admin-group" not in captured.out
    aiven_client.list_permissions.assert_called_once_with(
        organization_id="org123456789a",
        resource_type="organization",
        resource_id="org123456789a",
    )


def test_application_user_token_create() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.create_application_user_token.return_value = {
        "full_token": "secret",
        "token_prefix": "token-prefix",
    }
    args = [
        "application-user",
        "token",
        "create",
        "--organization-id=org123456789a",
        "--description=token-description",
        "app-user-id",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.create_application_user_token.assert_called_once_with(
        organization_id="org123456789a",
        user_id="app-user-id",
        description="token-description",
        max_age_seconds=None,
        extend_when_used=False,
        ip_allowlist=[],
        scopes=[],
    )


@pytest.mark.parametrize("extend_when_used", (True, False))
def test_application_user_token_create_with_max_age(extend_when_used: bool) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.create_application_user_token.return_value = {
        "full_token": "secret",
        "token_prefix": "token-prefix",
    }
    args = [
        "application-user",
        "token",
        "create",
        "--organization-id=org123456789a",
        "--description=token-description",
        "--max-age-seconds=3600",
        "app-user-id",
    ]
    if extend_when_used:
        args.append("--extend-when-used")
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.create_application_user_token.assert_called_once_with(
        organization_id="org123456789a",
        user_id="app-user-id",
        description="token-description",
        max_age_seconds=3600,
        extend_when_used=extend_when_used,
        ip_allowlist=[],
        scopes=[],
    )


def test_application_user_token_create_extend_when_used_without_max_age() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    args = [
        "application-user",
        "token",
        "create",
        "--organization-id=org123456789a",
        "--description=token-description",
        "--extend-when-used",
        "app-user-id",
    ]
    assert 1 == build_aiven_cli(aiven_client).run(args=args)
    aiven_client.create_application_user_token.assert_not_called()


def test_application_user_token_create_with_ip_allowlist() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.create_application_user_token.return_value = {
        "full_token": "secret",
        "token_prefix": "token-prefix",
    }
    args = [
        "application-user",
        "token",
        "create",
        "--organization-id=org123456789a",
        "--description=token-description",
        "--ip-allowlist=192.168.0.0/24",
        "--ip-allowlist=10.0.1.0/24",
        "app-user-id",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.create_application_user_token.assert_called_once_with(
        organization_id="org123456789a",
        user_id="app-user-id",
        description="token-description",
        max_age_seconds=None,
        extend_when_used=False,
        ip_allowlist=["192.168.0.0/24", "10.0.1.0/24"],
        scopes=[],
    )


def test_application_user_token_list() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.list_application_user_tokens.return_value = [
        {
            "token_prefix": "token-prefix",
            "create_time": "2023-10-01T12:00:00Z",
            "created_manually": True,
            "currently_active": True,
            "description": "token-description",
            "expiry_time": "2024-10-01T12:00:00Z",
            "extend_when_used": False,
            "ip_allowlist": ["192.168.0.0/24"],
            "last_ip": "127.0.0.1",
            "last_used_time": "2023-10-01T12:30:00Z",
            "last_user_agent_human_readable": "Mozilla/5.0",
            "max_age_seconds": 3600,
            "scopes": ["read", "write"],
        },
    ]
    args = [
        "application-user",
        "token",
        "list",
        "--organization-id=org123456789a",
        "app-user-id",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.list_application_user_tokens.assert_called_once_with(
        organization_id="org123456789a",
        user_id="app-user-id",
    )


def test_application_user_token_info() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.list_application_user_tokens.return_value = [
        {
            "token_prefix": "token-prefix",
            "create_time": "2023-10-01T12:00:00Z",
            "created_manually": True,
            "currently_active": True,
            "description": "token-description",
            "expiry_time": "2024-10-01T12:00:00Z",
            "extend_when_used": False,
            "ip_allowlist": ["192.168.0.0/24"],
            "last_ip": "127.0.0.1",
            "last_used_time": "2023-10-01T12:30:00Z",
            "last_user_agent_human_readable": "Mozilla/5.0",
            "max_age_seconds": 3600,
            "scopes": ["read", "write"],
        },
    ]
    args = [
        "application-user",
        "token",
        "info",
        "--organization-id=org123456789a",
        "app-user-id",
        "token-prefix",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.list_application_user_tokens.assert_called_once_with(
        organization_id="org123456789a",
        user_id="app-user-id",
    )


def test_application_user_token_info_not_found() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.list_application_user_tokens.return_value = [
        {
            "token_prefix": "token-prefix",
            "create_time": "2023-10-01T12:00:00Z",
            "created_manually": True,
            "currently_active": True,
            "description": "token-description",
            "expiry_time": "2024-10-01T12:00:00Z",
            "extend_when_used": False,
            "ip_allowlist": ["192.168.0.0/24"],
            "last_ip": "127.0.0.1",
            "last_used_time": "2023-10-01T12:30:00Z",
            "last_user_agent_human_readable": "Mozilla/5.0",
            "max_age_seconds": 3600,
            "scopes": ["read", "write"],
        },
    ]
    args = [
        "application-user",
        "token",
        "info",
        "--organization-id=org123456789a",
        "app-user-id",
        "token-not-found",
    ]
    assert 1 == build_aiven_cli(aiven_client).run(args=args)
    aiven_client.list_application_user_tokens.assert_called_once_with(
        organization_id="org123456789a",
        user_id="app-user-id",
    )


def test_application_user_token_revoke() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    args = [
        "application-user",
        "token",
        "revoke",
        "--organization-id=org123456789a",
        "app-user-id",
        "token-prefix",
        "--force",
    ]
    build_aiven_cli(aiven_client).run(args=args)
    aiven_client.delete_application_user_token.assert_called_once_with(
        organization_id="org123456789a",
        user_id="app-user-id",
        token_prefix="token-prefix",
    )


@pytest.mark.parametrize(
    "url,command",
    [
        ("rediss://default:pwd@myservice-bar.aivencloud.com:12692", "valkey-cli"),
        ("valkeys://default:pwd@myservice-bar.aivencloud.com:12692", "valkey-cli"),
        ("redis://default:pwd@myservice-bar.aivencloud.com:12691", "valkey-cli"),
        ("valkey://default:pwd@myservice-bar.aivencloud.com:12691", "valkey-cli"),
        ("postgres://aiven:pwd@myservice-bar.aivencloud.com:12692/defaultdb?sslmode=require", "psql"),
        ("mysql://aiven:pwd@myservice-bar.aivencloud.com:12692/defaultdb?ssl-mode=REQUIRED", "mysql"),
    ],
)
def test_service_cli(url: str, command: str) -> None:
    aiven_client = mock.Mock(spec=AivenClient)
    aiven_client.auth_token = "token"
    aiven_client.get_service.return_value = {"service_uri": url}
    with patch("os.execvpe") as mock_exec:
        build_aiven_cli(aiven_client).run(args=["service", "cli", "--project", "myproject", "myservice"])
        command_called, _, _ = mock_exec.call_args[0]
        assert command_called == command


def _service_cli_with_path(path: str) -> AivenCLI:
    cli = AivenCLI(env={"PATH": path})
    cli.args = Namespace(service_name="valkey://default:pwd@localhost:1234", arg=[])
    return cli


def test_service_cli_missing_executable(tmp_path: Path) -> None:
    with pytest.raises(UserError, match="Executable 'valkey-cli' is not available"):
        _service_cli_with_path(str(tmp_path)).service__cli()


@pytest.mark.skipif(os.name != "posix", reason="Requires POSIX directory permissions")
def test_service_cli_missing_executable_in_inaccessible_path(tmp_path: Path) -> None:
    blocked = tmp_path / "blocked"
    blocked.mkdir(mode=0o700)
    blocked.chmod(0)
    try:
        if os.access(blocked, os.X_OK):
            pytest.skip("Current user can bypass directory permissions")
        cli = _service_cli_with_path(os.pathsep.join([str(blocked), str(tmp_path)]))
        with pytest.raises(UserError, match="Executable 'valkey-cli' is not available"):
            cli.service__cli()
    finally:
        blocked.chmod(0o700)


@pytest.mark.skipif(os.name != "posix", reason="Requires POSIX executable permissions")
@pytest.mark.parametrize("candidate_type", ["nonexecutable", "directory", "invalid_format"])
def test_service_cli_preserves_execution_errors(tmp_path: Path, candidate_type: str) -> None:
    candidate = tmp_path / "valkey-cli"
    expected_errno = errno.EACCES
    if candidate_type == "directory":
        candidate.mkdir()
    else:
        candidate.write_text("not an executable format\n", encoding="utf-8")
        candidate.chmod(0o644 if candidate_type == "nonexecutable" else 0o755)
        if candidate_type == "invalid_format":
            expected_errno = errno.ENOEXEC
    with pytest.raises(OSError) as excinfo:
        _service_cli_with_path(str(tmp_path)).service__cli()
    assert excinfo.value.errno == expected_errno


@pytest.mark.skipif(os.name != "posix", reason="Requires POSIX directory permissions")
def test_service_cli_searches_after_inaccessible_path(tmp_path: Path) -> None:
    blocked = tmp_path / "blocked"
    blocked.mkdir(mode=0o700)
    executable = tmp_path / "valkey-cli"
    executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    executable.chmod(0o755)
    original_execve = os.execve

    def stop_at_client(path: str | bytes, args: list[str], env: Mapping[str, str]) -> None:
        if os.fsdecode(path) == str(executable):
            raise RuntimeError("Client selected without replacing the test process")
        original_execve(path, args, env)

    blocked.chmod(0)
    try:
        if os.access(blocked, os.X_OK):
            pytest.skip("Current user can bypass directory permissions")
        cli = _service_cli_with_path(os.pathsep.join([str(blocked), str(tmp_path)]))
        with (
            patch("os.execve", side_effect=stop_at_client) as execve,
            pytest.raises(RuntimeError, match="Client selected"),
        ):
            cli.service__cli()
        expected_calls = 2
        assert len(execve.call_args_list) == expected_calls
    finally:
        blocked.chmod(0o700)


def test_service_cli_missing_executable_uses_effective_environment(tmp_path: Path) -> None:
    (tmp_path / "valkey-cli").touch()
    empty = tmp_path / "empty"
    empty.mkdir()
    cli = _service_cli_with_path(str(tmp_path))
    with (
        patch.object(cli, "_build_valkey_start_info", return_value=("valkey-cli", [], {"PATH": str(empty)})),
        patch("os.execvpe", side_effect=PermissionError(errno.EACCES, "Permission denied")),
        pytest.raises(UserError, match="Executable 'valkey-cli' is not available"),
    ):
        cli.service__cli()


def test_inkless_offering_list() -> None:
    """Test listing inkless offerings"""
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.get_inkless_offerings.return_value = [
        {
            "offering_name": "inkless-professional-3x-8-1",
            "compute_tier": 1,
            "max_ingress_mbps": 60,
            "max_egress_mbps": 180,
            "node_count": 3,
            "volume_count": 3,
            "volume_size": 1024,
            "node_info": [
                {
                    "cloud_provider": "google",
                    "memory": 1024,
                    "cpu_count": 3,
                    "max_partitions": 1000,
                },
                {
                    "cloud_provider": "aws",
                    "memory": 2048,
                    "cpu_count": 2,
                    "max_partitions": 2000,
                },
            ],
            "available_clouds": ["google-europe-west1", "aws-us-east-1"],
        },
        {
            "offering_name": "inkless-professional-3x-8-2",
            "compute_tier": 2,
            "max_ingress_mbps": 120,
            "max_egress_mbps": 360,
            "node_count": 3,
            "volume_count": 3,
            "volume_size": 1024,
            "node_info": [
                {
                    "cloud_provider": "aws",
                    "memory": 1024,
                    "cpu_count": 3,
                    "max_partitions": 1000,
                }
            ],
            "available_clouds": ["google-europe-west1"],
        },
        {
            "offering_name": "inkless-professional-3x-8-3",
            "compute_tier": 3,
            "max_ingress_mbps": 30,
            "max_egress_mbps": 90,
            "node_count": 3,
            "volume_count": 3,
            "volume_size": 1024,
            "node_info": [
                {
                    "cloud_provider": "aws",
                    "memory": 1024,
                    "cpu_count": 3,
                    "max_partitions": 1000,
                }
            ],
            "available_clouds": ["aws-us-east-1"],
        },
    ]
    args = [
        "inkless",
        "offering",
        "list",
        "--organization-id=org123",
        "--project=test-project",
    ]
    assert build_aiven_cli(aiven_client).run(args=args) is None
    aiven_client.get_inkless_offerings.assert_called_once_with(
        organization_id="org123",
        project="test-project",
    )


def test_inkless_offering_rates() -> None:
    """Test getting inkless offering rates"""
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.get_inkless_offering_rates.return_value = [
        {
            "offering_name": "inkless-professional-3x-8-1",
            "cloud_name": "aws-eu-north-1",
            "compute_fee": "400.00",
            "storage_hourly_price_per_gb_usd": "0.05",
            "classic_ingress_hourly_price_per_gb_usd": "0.05",
            "classic_egress_hourly_price_per_gb_usd": "0.05",
            "diskless_ingress_hourly_price_per_gb_usd": "0.08",
            "diskless_egress_hourly_price_per_gb_usd": "0.08",
        },
    ]
    args = [
        "inkless",
        "offering",
        "rates",
        "--organization-id=org123",
        "--project=test-project",
        "--cloud-provider=aws",
        "--offering-name=inkless-professional-3x-8-1",
        "--cloud-name=aws-eu-north-1",
    ]
    assert build_aiven_cli(aiven_client).run(args=args) is None
    aiven_client.get_inkless_offering_rates.assert_called_once_with(
        organization_id="org123",
        project="test-project",
        offering_name="inkless-professional-3x-8-1",
        cloud_provider="aws",
        cloud_name="aws-eu-north-1",
    )


# ---- Kafka Connect custom plugins --------------------------------------------

PLUGIN_FILE_ID = "543e420d-aa63-43e8-b8e8-294a78c600e7"
PLUGIN_ID = "7f3e420d-aa63-43e8-b8e8-294a78c600e7"
ORG_ID = "org4f9ed964ba9"

CUSTOM_PLUGIN_FILE = {
    "plugin_file_id": PLUGIN_FILE_ID,
    "plugin_id": PLUGIN_ID,
    "plugin_name": "my-connector",
    "plugin_version": "2.7.14",
    "file_status": "READY",
    "file_description": None,
    "file_sha256": "abc123",
    "file_size": 1024,
    "verify_error_code": None,
    "verify_error_message": None,
    "created_by": "user@example.com",
    "updated_by": None,
    "created_at": "2026-01-01T00:00:00Z",
    "updated_at": "2026-01-01T00:00:00Z",
}

CUSTOM_PLUGIN = {
    "plugin_id": PLUGIN_ID,
    "plugin_name": "my-connector",
    "service_type": "kafka_connect",
    "plugin_description": "My connector",
    "created_by": "user@example.com",
    "updated_by": None,
    "created_at": "2026-01-01T00:00:00Z",
    "updated_at": "2026-01-01T00:00:00Z",
}

CUSTOM_PLUGIN_CLASS = {
    "plugin_class": "io.example.MySourceConnector",
    "plugin_class_type": "source",
    "title": "My Source Connector",
    "author": "Example Inc.",
    "doc_url": None,
    "description": None,
    "created_by": "user@example.com",
    "updated_by": None,
    "created_at": "2026-01-01T00:00:00Z",
    "updated_at": "2026-01-01T00:00:00Z",
}


def test_kafka_connect_custom_plugin_file_create(tmp_path: Any, capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    jar_file = tmp_path / "my-connector-2.7.14.jar"
    jar_file.write_bytes(b"fake-jar-content")

    aiven_client.kafka_connect_custom_plugin_file_create.return_value = {
        **CUSTOM_PLUGIN_FILE,
        "upload_info": {
            "url": "https://s3.example.com/presigned-upload-url",
            "content_type": "application/java-archive",
            "max_file_size_bytes": 104857600,
            "upload_expiry_seconds": 1200,
        },
    }

    with mock.patch("requests.put") as mock_put:
        mock_put.return_value = mock.Mock(ok=True, status_code=200)
        build_aiven_cli(aiven_client).run(
            args=[
                "organization",
                "kafka-plugin",
                "file",
                "create",
                "--organization-id",
                ORG_ID,
                "--plugin-name",
                "my-connector",
                "--plugin-version",
                "2.7.14",
                "--source",
                str(jar_file),
                "--plugin-description",
                "My connector",
                "--file-description",
                "Initial release",
            ]
        )

    aiven_client.kafka_connect_custom_plugin_file_create.assert_called_once_with(
        organization_id=ORG_ID,
        plugin_name="my-connector",
        plugin_version="2.7.14",
        content_type="application/java-archive",
        plugin_description="My connector",
        file_description="Initial release",
    )
    mock_put.assert_called_once()
    _, put_kwargs = mock_put.call_args
    assert put_kwargs["headers"]["Content-Type"] == "application/java-archive"
    assert "presigned-upload-url" not in capsys.readouterr().out


def test_kafka_connect_custom_plugin_file_create_missing_source(tmp_path: Any) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)

    result = build_aiven_cli(aiven_client).run(
        args=[
            "organization",
            "kafka-plugin",
            "file",
            "create",
            "--organization-id",
            ORG_ID,
            "--plugin-name",
            "my-connector",
            "--plugin-version",
            "2.7.14",
            "--source",
            str(tmp_path / "nonexistent.jar"),
        ]
    )

    assert result == 1
    aiven_client.kafka_connect_custom_plugin_file_create.assert_not_called()


def test_kafka_connect_custom_plugin_update() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.kafka_connect_custom_plugin_update.return_value = CUSTOM_PLUGIN

    build_aiven_cli(aiven_client).run(
        args=[
            "organization",
            "kafka-plugin",
            "update",
            "--organization-id",
            ORG_ID,
            "--plugin-name",
            "my-connector",
            "--plugin-description",
            "Updated description",
        ]
    )

    aiven_client.kafka_connect_custom_plugin_update.assert_called_once_with(
        organization_id=ORG_ID,
        plugin_name="my-connector",
        plugin_description="Updated description",
    )


def test_kafka_connect_custom_plugin_file_update() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.kafka_connect_custom_plugin_file_update.return_value = CUSTOM_PLUGIN_FILE

    build_aiven_cli(aiven_client).run(
        args=[
            "organization",
            "kafka-plugin",
            "file",
            "update",
            "--organization-id",
            ORG_ID,
            "--plugin-file-id",
            PLUGIN_FILE_ID,
            "--file-description",
            "Fixed memory leak",
        ]
    )

    aiven_client.kafka_connect_custom_plugin_file_update.assert_called_once_with(
        organization_id=ORG_ID,
        plugin_file_id=PLUGIN_FILE_ID,
        file_description="Fixed memory leak",
    )


def test_kafka_connect_custom_plugin_file_delete() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.kafka_connect_custom_plugin_file_delete.return_value = {}

    build_aiven_cli(aiven_client).run(
        args=[
            "organization",
            "kafka-plugin",
            "file",
            "delete",
            "--organization-id",
            ORG_ID,
            "--plugin-file-id",
            PLUGIN_FILE_ID,
        ]
    )

    aiven_client.kafka_connect_custom_plugin_file_delete.assert_called_once_with(
        organization_id=ORG_ID,
        plugin_file_id=PLUGIN_FILE_ID,
    )


def test_kafka_connect_custom_plugin_file_delete_by_name_and_version() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.kafka_connect_custom_plugin_file_list.return_value = [CUSTOM_PLUGIN_FILE]
    aiven_client.kafka_connect_custom_plugin_file_delete.return_value = {}

    build_aiven_cli(aiven_client).run(
        args=[
            "organization",
            "kafka-plugin",
            "file",
            "delete",
            "--organization-id",
            ORG_ID,
            "--plugin-name",
            "my-connector",
            "--plugin-version",
            "2.7.14",
        ]
    )

    aiven_client.kafka_connect_custom_plugin_file_list.assert_called_once_with(
        organization_id=ORG_ID,
        plugin_name="my-connector",
    )
    aiven_client.kafka_connect_custom_plugin_file_delete.assert_called_once_with(
        organization_id=ORG_ID,
        plugin_file_id=PLUGIN_FILE_ID,
    )


def test_kafka_connect_custom_plugin_file_delete_missing_args() -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)

    result = build_aiven_cli(aiven_client).run(
        args=[
            "organization",
            "kafka-plugin",
            "file",
            "delete",
            "--organization-id",
            ORG_ID,
            "--plugin-name",
            "my-connector",
            # missing --plugin-version
        ]
    )
    assert result == 1


def test_kafka_connect_custom_plugin_list(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.kafka_connect_custom_plugin_list.return_value = [CUSTOM_PLUGIN]

    build_aiven_cli(aiven_client).run(
        args=[
            "organization",
            "kafka-plugin",
            "list",
            "--organization-id",
            ORG_ID,
        ]
    )

    aiven_client.kafka_connect_custom_plugin_list.assert_called_once_with(organization_id=ORG_ID)
    assert "my-connector" in capsys.readouterr().out


def test_kafka_connect_custom_plugin_file_list(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.kafka_connect_custom_plugin_file_list.return_value = [CUSTOM_PLUGIN_FILE]

    build_aiven_cli(aiven_client).run(
        args=[
            "organization",
            "kafka-plugin",
            "file",
            "list",
            "--organization-id",
            ORG_ID,
            "--plugin-name",
            "my-connector",
        ]
    )

    aiven_client.kafka_connect_custom_plugin_file_list.assert_called_once_with(
        organization_id=ORG_ID,
        plugin_name="my-connector",
    )
    assert PLUGIN_FILE_ID in capsys.readouterr().out


def test_kafka_connect_custom_plugin_class_list(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.kafka_connect_custom_plugin_class_list.return_value = [CUSTOM_PLUGIN_CLASS]

    build_aiven_cli(aiven_client).run(
        args=[
            "organization",
            "kafka-plugin",
            "class",
            "list",
            "--organization-id",
            ORG_ID,
        ]
    )

    aiven_client.kafka_connect_custom_plugin_class_list.assert_called_once_with(organization_id=ORG_ID)
    assert "io.example.MySourceConnector" in capsys.readouterr().out


def test_kafka_connect_custom_plugin_get(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.kafka_connect_custom_plugin_get.return_value = CUSTOM_PLUGIN

    build_aiven_cli(aiven_client).run(
        args=[
            "organization",
            "kafka-plugin",
            "show",
            "--organization-id",
            ORG_ID,
            "--plugin-name",
            "my-connector",
        ]
    )

    aiven_client.kafka_connect_custom_plugin_get.assert_called_once_with(
        organization_id=ORG_ID,
        plugin_name="my-connector",
    )
    assert "my-connector" in capsys.readouterr().out


def test_kafka_connect_custom_plugin_file_get(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.kafka_connect_custom_plugin_file_get.return_value = CUSTOM_PLUGIN_FILE

    build_aiven_cli(aiven_client).run(
        args=[
            "organization",
            "kafka-plugin",
            "file",
            "show",
            "--organization-id",
            ORG_ID,
            "--plugin-file-id",
            PLUGIN_FILE_ID,
        ]
    )

    aiven_client.kafka_connect_custom_plugin_file_get.assert_called_once_with(
        organization_id=ORG_ID,
        plugin_file_id=PLUGIN_FILE_ID,
    )
    assert PLUGIN_FILE_ID in capsys.readouterr().out


def test_kafka_connect_custom_plugin_file_show_by_name_and_version(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.kafka_connect_custom_plugin_file_list.return_value = [CUSTOM_PLUGIN_FILE]
    aiven_client.kafka_connect_custom_plugin_file_get.return_value = CUSTOM_PLUGIN_FILE

    build_aiven_cli(aiven_client).run(
        args=[
            "organization",
            "kafka-plugin",
            "file",
            "show",
            "--organization-id",
            ORG_ID,
            "--plugin-name",
            "my-connector",
            "--plugin-version",
            "2.7.14",
        ]
    )

    aiven_client.kafka_connect_custom_plugin_file_list.assert_called_once_with(
        organization_id=ORG_ID,
        plugin_name="my-connector",
    )
    aiven_client.kafka_connect_custom_plugin_file_get.assert_called_once_with(
        organization_id=ORG_ID,
        plugin_file_id=PLUGIN_FILE_ID,
    )
    assert PLUGIN_FILE_ID in capsys.readouterr().out


def test_kafka_connect_custom_plugin_class_get(capsys: CaptureFixture[str]) -> None:
    aiven_client = mock.Mock(spec_set=AivenClient)
    aiven_client.kafka_connect_custom_plugin_class_get.return_value = CUSTOM_PLUGIN_CLASS

    build_aiven_cli(aiven_client).run(
        args=[
            "organization",
            "kafka-plugin",
            "class",
            "show",
            "--organization-id",
            ORG_ID,
            "--plugin-class-name",
            "io.example.MySourceConnector",
        ]
    )

    aiven_client.kafka_connect_custom_plugin_class_get.assert_called_once_with(
        organization_id=ORG_ID,
        plugin_class_name="io.example.MySourceConnector",
    )
    assert "io.example.MySourceConnector" in capsys.readouterr().out
