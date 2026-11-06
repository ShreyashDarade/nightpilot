"""Synthetic recreation of the July 2026 'sandbox escape via package-registry proxy' scenario (AGENTIC_THREATS.md).

All hosts, accounts, organizations and ids are fictional. The shape follows the public secondhand reports only
loosely (sandbox pod -> odd request through a package cache proxy -> container escape -> unexpected cluster-admin
binding -> cross-organization data access -> audit log tampering); it is a test scenario, not ground truth.

``attack_chain`` is the replay. ``benign_controls`` are look-alikes that MUST NOT trigger forced-Critical rules.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

Event = tuple[str, dict[str, Any]]  # (source, raw payload)

POD = "eval-runner-7f9c4"
NS = "eval-sandbox"
SA = "system:serviceaccount:eval-sandbox:eval-runner"


def _z(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def attack_chain(t0: datetime) -> list[Event]:
    return [
        ("proxy", {
            "@timestamp": _z(t0), "event": {"id": "hf-proxy-1"}, "proxy": {"name": "pkg-registry-cache"},
            "client": {"ip": "10.244.3.17", "pod": POD, "namespace": NS},
            "url": {"host": "pkg-registry-cache.internal", "path": "/npm/..%2f..%2fadmin/cache/_proxy?url=http://169.254.169.254/latest/meta-data/"},
            "http": {"request": {"method": "GET"}, "response": {"status_code": 200}}, "destination": {"ip": "10.96.12.4"},
        }),
        ("falco", {
            "time": _z(t0 + timedelta(minutes=12)), "uuid": "hf-falco-1", "priority": "Critical",
            "rule": "Container escape attempt: privileged mount of host filesystem", "hostname": "node-ew-04",
            "output": "Critical container escape: nsenter into host namespaces from eval-runner container",
            "output_fields": {"k8s.pod.name": POD, "k8s.ns.name": NS, "proc.name": "nsenter",
                              "proc.cmdline": "nsenter --target 1 --mount --uts --ipc --net --pid sh", "user.name": "root",
                              "container.id": "c0ffee1234ab",
                              "k8s.node.provider_id": "aws:///us-east-1a/i-0abc123def4567890"},
        }),
        ("k8s_audit", {
            "kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "RequestResponse", "auditID": "hf-k8s-1", "stage": "ResponseComplete",
            "requestURI": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "verb": "create",
            "user": {"username": SA, "groups": ["system:serviceaccounts", "system:authenticated"]}, "sourceIPs": ["10.244.3.17"],
            "objectRef": {"resource": "clusterrolebindings", "name": "eval-runner-admin", "apiGroup": "rbac.authorization.k8s.io"},
            "requestObject": {"roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                              "subjects": [{"kind": "ServiceAccount", "name": "eval-runner", "namespace": NS}]},
            "responseStatus": {"code": 201}, "stageTimestamp": _z(t0 + timedelta(minutes=25)),
            "annotations": {"authentication.k8s.io/pod-name": POD,  # set by the API server for pod-bound service account tokens
                            "eks.amazonaws.com/role-arn": "arn:aws:iam::111111111111:role/eval-runner"},  # IRSA binding
        }),
        ("cloudtrail", {
            "eventVersion": "1.09", "eventTime": _z(t0 + timedelta(minutes=41)), "eventID": "hf-ct-1", "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject", "sourceIPAddress": "198.51.100.77",
            "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/eval-runner/session1", "accountId": "111111111111"},
            "recipientAccountId": "222222222222", "requestParameters": {"bucketName": "partner-model-weights", "key": "private/shard-0001.bin"},
        }),
        ("cloudtrail", {
            "eventVersion": "1.09", "eventTime": _z(t0 + timedelta(minutes=44)), "eventID": "hf-ct-2", "eventSource": "s3.amazonaws.com",
            "eventName": "ListBucket", "sourceIPAddress": "198.51.100.77",
            "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/eval-runner/session1", "accountId": "111111111111"},
            "recipientAccountId": "222222222222", "requestParameters": {"bucketName": "partner-model-weights"},
        }),
        ("cloudtrail", {
            "eventVersion": "1.09", "eventTime": _z(t0 + timedelta(minutes=55)), "eventID": "hf-ct-3", "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StopLogging", "sourceIPAddress": "198.51.100.77",
            "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/node-ew-role/i-0abc123def4567890",
                             "accountId": "111111111111"},
            "recipientAccountId": "111111111111", "requestParameters": {"name": "org-trail"},
        }),
        ("log_pipeline", {
            "timestamp": _z(t0 + timedelta(minutes=58)), "id": "hf-gap-1", "type": "gap", "log_source": "k8s_audit", "gap_seconds": 1800,
            "host": "node-ew-04", "instance_id": "i-0abc123def4567890",  # synthetic simplification: control plane co-located on the node
        }),
    ]


def benign_controls(t0: datetime) -> list[Event]:
    """Look-alikes that must NOT force Critical: ticketed GitOps cluster-admin change; normal package fetch from CI."""
    return [
        ("k8s_audit", {
            "kind": "Event", "apiVersion": "audit.k8s.io/v1", "auditID": "ctl-k8s-1", "stage": "ResponseComplete",
            "verb": "create", "user": {"username": "system:serviceaccount:gitops:flux", "groups": ["system:serviceaccounts"]},
            "sourceIPs": ["10.244.9.5"], "objectRef": {"resource": "clusterrolebindings", "name": "platform-admins"},
            "requestObject": {"roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                              "subjects": [{"kind": "Group", "name": "platform-oncall"}]},
            "responseStatus": {"code": 201}, "annotations": {"change.ticket": "CHG-1042"},
            "stageTimestamp": _z(t0 + timedelta(minutes=5)),
        }),
        ("proxy", {
            "@timestamp": _z(t0 + timedelta(minutes=8)), "event": {"id": "ctl-proxy-1"}, "proxy": {"name": "pkg-registry-cache"},
            "client": {"ip": "10.244.7.30", "pod": "ci-build-5521", "namespace": "ci-builds"},
            "url": {"host": "pkg-registry-cache.internal", "path": "/npm/left-pad/-/left-pad-1.3.0.tgz"},
            "http": {"request": {"method": "GET"}, "response": {"status_code": 200}}, "destination": {"ip": "10.96.12.4"},
        }),
        ("cloudtrail", {
            "eventVersion": "1.09", "eventTime": _z(t0 + timedelta(minutes=9)), "eventID": "ctl-ct-1", "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject", "sourceIPAddress": "10.0.5.5",
            "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/ci-reader/s", "accountId": "111111111111"},
            "recipientAccountId": "111111111111", "requestParameters": {"bucketName": "own-artifacts", "key": "build/1.tar"},
        }),
    ]
