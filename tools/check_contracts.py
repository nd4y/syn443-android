from pathlib import Path
import hashlib,json,re
root=Path(__file__).resolve().parent.parent
lock=json.loads((root/"contracts/lock.json").read_text())
assert lock["version"]=="0.1.0"
for name,digest in lock["files"].items():
    assert re.fullmatch(r"[a-z0-9.-]+\.json",name)
    assert hashlib.sha256((root/"contracts/v1"/name).read_bytes()).hexdigest()==digest,name
data=json.loads((root/"contracts/v1/decision-vectors.json").read_text())
names=[c["name"] for c in data["cases"]+data["invalidCases"]]
assert len(names)==len(set(names))
for case in data["cases"]:
    ids={c["id"] for c in case["input"]["candidates"]}
    result=case["expected"]; order=result["orderedPathIds"]
    assert len(order)==len(set(order)) and set(order)<=ids
    assert result["selectedPathId"]==(order[0] if order else None)
    assert {r["pathId"] for r in result["rejected"]}==ids-set(order)
print(f'Contract {lock["version"]}: hashes, {len(data["cases"])} valid and {len(data["invalidCases"])} invalid fixtures verified')


assert {"local-trial.schema.json","local-trial-vectors.json"} <= lock["files"].keys()
local_trial = json.loads((root / "contracts/v1/local-trial-vectors.json").read_text())
assert local_trial["schemaVersion"] == 1
assert len({case["name"] for case in local_trial["cases"]}) == len(local_trial["cases"]) == 36
print("Local trial: shared schema and 36 distinct permit cases locked")

# Delivery always uses the same canonical device assertion with a fresh proof.
import base64
proof_name = "local-trial-bootstrap-witness-v2.json"
delivery_name = "local-trial-delivery-device-openapi.json"
assert {proof_name, delivery_name} <= lock["files"].keys()
signed_input = json.loads((root / "contracts/v1" / proof_name).read_bytes())
wire = json.dumps(signed_input["request"], ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
assert len(wire) <= 1024
assert base64.urlsafe_b64encode(hashlib.sha256(wire).digest()).rstrip(b"=").decode() == signed_input["bodyHash"]
delivery = json.loads((root / "contracts/v1" / delivery_name).read_bytes())
review_path = "/v1/device/local-trial/review"
assert set(delivery["paths"]) == {"/v1/device/local-trial/delivery", review_path}
post = delivery["paths"]["/v1/device/local-trial/delivery"]["post"]
assert post["security"] == [{"deviceDPoP": []}]
assert post["x-syn443-max-request-bytes"] == 1024 and post["x-syn443-max-success-response-bytes"] == 353718
schema = post["requestBody"]["content"]["application/json"]["schema"]
assert schema["additionalProperties"] is False
assert set(schema["properties"]) == set(schema["required"]) == set(signed_input["request"])
assert schema["properties"]["targetDevice"]["pattern"] == "^[a-zA-Z0-9_-]{24,64}$"
assert schema["properties"]["schemaVersion"]["const"] == signed_input["request"]["schemaVersion"] == 2
assert post["responses"]["200"]["headers"]["Cache-Control"]["schema"]["const"] == "no-store"
review = delivery["paths"][review_path]["post"]
assert review["operationId"] == "reviewLocalTrialForOwnDevice" and post["operationId"] == "readLocalTrialForOwnDevice"
assert review["requestBody"] == post["requestBody"] and review["security"] == post["security"]
assert review["parameters"] == post["parameters"]
assert review["x-syn443-max-request-bytes"] == review["x-syn443-max-success-response-bytes"] == 1024
projection = review["responses"]["200"]
assert projection["headers"] == post["responses"]["200"]["headers"]
model = projection["content"]["application/json"]["schema"]
attributes = ["schemaVersion", "admissionId", "adminIntentHash", "previewHash", "proposalHash",
              "authorizationBinding", "candidateContentHash", "createdAtMs", "trialUntilMs",
              "restoreUntilMs", "trialAuthorityUntilMs", "baselineAuthorityUntilMs"]
assert model["additionalProperties"] is False
assert model["required"] == list(model["properties"]) == attributes
assert model["properties"]["schemaVersion"] == {"const": 1}
for field in attributes[1:]:
    kind = "timestamp" if field.endswith("Ms") else ("contentHash" if field == "candidateContentHash" else "digest")
    assert model["properties"][field] == {"$ref": "local-trial.schema.json#/$defs/" + kind}
print("Device trial review and delivery use the locked witness and independent proofs")

route_graph=json.loads((root/"contracts/v1/route-graph-vectors.json").read_text())
assert route_graph["schemaVersion"]==1
route_names=[c["name"] for c in route_graph["validCases"]+route_graph["invalidCases"]]
assert len(route_names)==len(set(route_names)) and len(route_graph["invalidCases"])>=60
assert {"route-graph.schema.json","route-graph-vectors.json"} <= lock["files"].keys()
print("Closed route graph: shared positive/negative contract fixtures locked")

# Restrict schema metadata to the authorized capability snapshot and the
# two documented responses in the marked policy read.
enrollment_api = json.loads((root / "contracts/v1/enrollment-openapi.json").read_text())
inventory_schemas = enrollment_api["components"]["schemas"]
for name in ("Enroll", "CapabilityInput", "CapabilitySnapshot"):
    assert inventory_schemas[name]["properties"]["capabilities"]["maxItems"] == 22
for name in ("CapabilitySnapshot", "CapabilityRequest"):
    assert inventory_schemas[name]["properties"]["version"]["maximum"] == 19
hint = "X-SYN443-Device-Capability-Schema"
for path, methods in enrollment_api["paths"].items():
    for method, action in methods.items():
        if not isinstance(action, dict):
            continue
        proof_marker = [p for p in action.get("parameters", []) if p.get("name") == "X-SYN443-Accept-HTTPS-Body"]
        inventory = method in ("get", "post") and path in {"/v1/device/capabilities", "/v1/devices/capabilities"}
        extension = [p for p in action.get("parameters", []) if p.get("name") == "X-SYN443-Accept-Extended-Capabilities"]
        assert len(extension) == int(inventory)
        if inventory:
            item, = extension
            assert item["in"] == "header" and item["required"] is False
            assert item["schema"] == {"type": "string", "const": "1"}
        negotiated = inventory or (method == "get" and path == "/v1/device/policy")
        assert len(proof_marker) == int(negotiated)
        if negotiated:
            marker, = proof_marker
            assert marker["in"] == "header" and marker["required"] is False
            assert marker["schema"] == {"type": "string", "const": "1"}
        policy_get = method == "get" and path == "/v1/device/policy"
        expiry = [p for p in action.get("parameters", []) if p.get("name", "").lower() == "x-syn443-accept-subscription-expiry"]
        assert len(expiry) == int(policy_get)
        if policy_get:
            assert expiry[0]["in"] == "header" and expiry[0]["required"] is False
            assert expiry[0]["schema"] == {"type": "string", "const": "1"}
        for status, response in action.get("responses", {}).items():
            receipts = [v for k, v in response.get("headers", {}).items() if k.lower() == "x-syn443-subscription-expiry"]
            assert len(receipts) == int(policy_get and status == "200")
            if receipts:
                assert receipts[0]["schema"] == {"type": "string", "minLength": 1, "maxLength": 2048}
                fields = receipts[0]["x-syn443-payload-schema"]
                assert fields["type"] == "object" and fields["additionalProperties"] is False
                expected_keys = {"schemaVersion", "policySha256", "targetDevice", "keyThumbprint", "policyRevision", "expiresAtMs"}
                assert set(fields["required"]) == set(fields["properties"]) == expected_keys
                assert len(fields["required"]) == len(expected_keys)
                assert fields["properties"]["schemaVersion"]["const"] == 1
                assert fields["properties"]["expiresAtMs"]["multipleOf"] == 1000
            header = response.get("headers", {}).get(hint)
            expected = method == "get" and (
                (path == "/v1/device/policy" and status in {"200", "409"})
                or (path == "/v1/device/capabilities" and status == "200")
            )
            assert (header is not None) == expected
            if expected:
                versions = ["18/15", "19/16"] + (["22/19"] if inventory else [])
                assert header["schema"] == {"type": "string", "enum": versions}

profile_name="route-check-profile-v2"
assert {profile_name+".schema.json",profile_name+"-vectors.json"} <= lock["files"].keys()
profiles=json.loads((root/"contracts/v1"/(profile_name+"-vectors.json")).read_text())
assert profiles["schemaVersion"]==1
groups=("validCases","invalidCases","invalidRawCases","truthCases","legacyCases")
profile_names=[case["name"] for group in groups for case in profiles[group]]
assert len(profile_names)==len(set(profile_names))
assert all(re.fullmatch(r"[A-Za-z0-9-]{1,100}",name) for name in profile_names)
assert len(profiles["validCases"])>=9 and len(profiles["invalidCases"])>=37
assert len(profiles["invalidRawCases"])>=6 and len(profiles["truthCases"])>=51
assert {"any-two","all-two","quorum-two-of-three","sequential-stages",
        "unconditional-security-gates","unordered-leaves-ordered-branches",
        "html-escape-canonical-hash"} <= {case["name"] for case in profiles["validCases"]}
for case in profiles["validCases"]+profiles["legacyCases"]:
    assert re.fullmatch(r"[0-9a-f]{64}",case["sha256"])
for case in profiles["invalidRawCases"]:
    assert isinstance(case["raw"],str) and 0<len(case["raw"].encode())<=24000
for case in profiles["truthCases"]:
    leaves={leaf["id"] for leaf in case["profile"]["leaves"]}
    assert set(case["results"])==set(case["leafStates"])==leaves
    assert len(case["visited"])==len(set(case["visited"]))
    assert set(case["visited"])<=leaves and case["expected"] in {"TRUE","FALSE","UNKNOWN"}
    assert set(case["results"].values())<={"TRUE","FALSE","UNKNOWN"}
    assert set(case["leafStates"].values())<={"TRUE","FALSE","UNKNOWN","SKIPPED"}
    assert {key for key,value in case["leafStates"].items() if value!="SKIPPED"}==set(case["visited"])
print("Bounded route check profile: common syntax, truth and legacy-hash fixtures locked")

# Keep the actual authenticated HTTP Action schema in sync without external refs.
profile_schema=json.loads((root/"contracts/v1/route-check-profile-v2.schema.json").read_text())
profile_api=json.loads((root/"contracts/v1/control-openapi.json").read_text())["components"]["schemas"]
profile_refs={"check":"RouteCheckProfileV2Check","leaf":"RouteCheckProfileV2Leaf","expr":"RouteCheckProfileV2Expr"}
def profile_api_value(value):
    if isinstance(value,dict):return {key:profile_api_value(item) for key,item in value.items()}
    if isinstance(value,list):return [profile_api_value(item) for item in value]
    if isinstance(value,str) and value.startswith("#/$defs/"):
        return "#/components/schemas/"+profile_refs[value.removeprefix("#/$defs/")]
    return value
assert profile_api["RouteCheckProfileV2"]==profile_api_value({key:value for key,value in profile_schema.items() if key not in {"$schema","$id","$defs"}})
for key,value in profile_schema["$defs"].items():
    assert profile_api[profile_refs[key]]==profile_api_value(value)
profile_row=profile_api["PlanOutboundChecks"]
assert profile_row["additionalProperties"] is False and profile_row["required"]==["outbound","required"]
assert profile_row["properties"]["profile"]=={"$ref":"#/components/schemas/RouteCheckProfileV2"}
assert profile_row["oneOf"]==[{"required":["checks"],"not":{"required":["profile"]}},{"required":["profile"],"not":{"required":["checks"]}}]
body_digest = {"type":"string","minLength":64,"maxLength":64,"pattern":"^[0-9a-f]{64}$"}
body_checks = [item for item in profile_schema["$defs"]["check"]["oneOf"]
               if item["properties"]["method"].get("const") == "https_body"]
assert len(body_checks) == 1
body_check = body_checks[0]
assert body_check["additionalProperties"] is False
assert set(body_check["properties"]) == set(body_check["required"]) == {"method", "target", "expected_body_sha256"}
assert body_check["properties"]["expected_body_sha256"] == body_digest
assert body_check["properties"]["target"]["pattern"] == "^https://"
legacy_check = profile_row["properties"]["checks"]["items"]
assert "https_body" in legacy_check["properties"]["method"]["enum"]
assert legacy_check["properties"]["expected_body_sha256"] == body_digest
assert {"if":{"properties":{"method":{"const":"https_body"}}},
        "then":{"required":["expected_body_sha256"],"properties":{"target":{"pattern":"^https://"}}},
        "else":{"not":{"required":["expected_body_sha256"]}}} in legacy_check["allOf"]
body_payload = json.loads((root/"contracts/v1/policy-payload.schema.json").read_bytes())
assert "route.https-body.v1" in body_payload["properties"]["requiredCapabilities"]["items"]["enum"]
restricted = "netbird.restricted.v1"
assert body_payload["properties"]["requiredCapabilities"]["items"]["enum"].count(restricted) == 1
restricted_rule, = (item["then"]["properties"] for item in body_payload["allOf"]
                    if item.get("if") == {"properties": {"requiredCapabilities": {"contains": {"const": restricted}}}})
assert restricted_rule["schemaVersion"] == {"const": 2} and restricted_rule["operation"] == {"const": "configure"}
assert restricted_rule["requiredCapabilities"] == {"allOf": [{"contains": {"const": item}} for item in (
    "netbird.direct", "netbird.vless", "overlay.credentials.v1", "network.cellular-detection.v1", "route.adaptive-tcp.v1")]}
print("HTTP control Action uses the same closed check profile and exact XOR row")


status_file = "support-status-openapi.json"
assert {status_file, "support-status.schema.json", "support-status-vectors.json"} <= lock["files"].keys()
status_api = json.loads((root / "contracts/v1" / status_file).read_text())
status_delivery = (
    root / "core/identity/src/main/kotlin/io/syn443/identity/SupportStatusDelivery.kt"
).read_text(encoding="utf-8")


def status_constant(name):
    value, = re.findall(r"^\s+const val " + name + r" = (.+)$", status_delivery, re.M)
    return json.loads(value)


offer_path = status_constant("OFFER_PATH")
result_path = status_constant("RESULT_PATH")
document_limit = status_constant("MAX_DOCUMENT_BYTES")
offer_limit = status_constant("MAX_OFFER_BYTES")
assert offer_path != result_path and {offer_path, result_path} == status_api["paths"].keys()
for path, limit in ((offer_path, offer_limit), (result_path, document_limit)):
    assert status_api["paths"][path].keys() == {"post"}
    operation = status_api["paths"][path]["post"]
    assert operation["x-syn443-max-request-bytes"] == document_limit
    assert operation["x-syn443-max-success-response-bytes"] == limit
    assert operation["security"] == [{"deviceDPoP": []}]
    assert operation["requestBody"]["required"] is True
    assert operation["requestBody"]["content"].keys() == {"application/json"}

offer = status_api["paths"][offer_path]["post"]
request = offer["requestBody"]["content"]["application/json"]["schema"]
assert request == {"type": "object", "additionalProperties": False, "maxProperties": 0}
reply = offer["responses"]["200"]["content"]["application/json"]["schema"]
assert reply["additionalProperties"] is False and set(reply["required"]) == {"command", "permit"}
assert reply["properties"].keys() == {"command", "permit"}
assert reply["properties"]["command"] == {"$ref": "support-status.schema.json#/$defs/command"}
assert "content" not in offer["responses"]["204"]
result = status_api["paths"][result_path]["post"]
request = result["requestBody"]["content"]["application/json"]["schema"]
assert request == {"$ref": "support-status.schema.json#/$defs/result"}
receipt, terminal = result["responses"]["200"]["content"]["application/json"]["schema"]["allOf"]
assert receipt == {"$ref": "support-status.schema.json#/$defs/receipt"}
assert terminal["properties"]["state"] == {"const": "completed"}
print("Support status v1: Android device paths, DPoP, closed replies and byte limits verified")

# Device revocation is a separate, ID-only operator read. It must never
# silently return the complete inventory of an inactive device.
_rev = json.loads((root / "contracts/v1/control-openapi.json").read_bytes())["components"]["schemas"]
_read, = [a for a in _rev["Action"]["oneOf"]
          if a["properties"]["action"].get("const") == "configuration.revocation.get"]
_payload = _read["properties"]["payload"]
assert _read["additionalProperties"] is False and _payload["additionalProperties"] is False
assert _payload["required"] == ["id"] and set(_payload["properties"]) == {"id"}
assert _payload["properties"]["id"]["pattern"] == "^[A-Za-z0-9_-]{1,64}$"
_result = _rev["ConfigurationRevocationStatus"]
_fields = {"device", "controlAccess", "netbirdPeer", "proxyRevocation", "observedAtMs"}
assert _result["additionalProperties"] is False and set(_result["required"]) == set(_result["properties"]) == _fields
assert _result["properties"]["controlAccess"]["enum"] == ["active", "revoked"]
assert _result["properties"]["netbirdPeer"]["enum"] == [
    "untracked", "never_issued", "managed", "pending", "blocked", "confirmed"]
assert _result["properties"]["proxyRevocation"]["const"] == "unsupported"
print("Scoped five-field revocation status contract verified")
_apply, = [a for a in _rev["Action"]["oneOf"]
           if a["properties"]["action"].get("const") == "configuration.revocation.apply"]
_req = _apply["properties"]
_payload = _req["payload"]
_input = _payload["properties"]
assert _apply["additionalProperties"] is False and _payload["additionalProperties"] is False
assert _req["version"]["const"] == 1
assert set(_apply["required"]) == set(_req) == {"version", "action", "requestId", "payload"}
assert set(_payload["required"]) == set(_input) == {"id", "confirmDevice", "reviewRequestId"}
assert _input["id"] == _input["confirmDevice"] == _read["properties"]["payload"]["properties"]["id"]
assert _input["reviewRequestId"] == _req["requestId"]
assert _req["requestId"]["pattern"] == "^[A-Za-z0-9_-]{24,128}$"
_receipt = _rev["ConfigurationRevocationReceipt"]
_out = _receipt["properties"]
assert _receipt["additionalProperties"] is False
assert set(_receipt["required"]) == set(_out) == {"device", "requestId", "recordedAtMs", "controlAccess", "proxyRevocation"}
assert _out["device"] == _input["id"] and _out["requestId"] == _req["requestId"]
assert _out["controlAccess"]["const"] == "revoked" and _out["proxyRevocation"]["const"] == "unsupported"
assert _out["recordedAtMs"] == {"type": "integer", "minimum": 1, "maximum": 9_007_199_254_740_991}
print("Scoped device confirmation and registration receipt contract verified")

# A recipient preview has no invitation ID, device, email, limit or link.
_find, = [a for a in _rev["Action"]["oneOf"]
          if a["properties"]["action"].get("const") == "invite.recipient.get"]
_issue, = [a for a in _rev["Action"]["oneOf"]
           if a["properties"]["action"].get("const") == "invite.issue"]
_lookup = _find["properties"]["payload"]
_inputs = _issue["properties"]["payload"]["properties"]
assert _find["additionalProperties"] is False and _lookup["additionalProperties"] is False
assert _find["required"] == _issue["required"]
assert _find["properties"]["requestId"] == _issue["properties"]["requestId"]
assert _find["properties"]["version"] == {"const": 1}
assert _lookup["required"] == ["owner"] and _lookup["properties"] == {"owner": _inputs["owner"]}
assert _inputs["owner"] == _inputs["grantHash"] == {"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$", "maxLength": 43}
_recipient = _rev["InvitationRecipient"]
assert _recipient["additionalProperties"] is False
assert set(_recipient["properties"]) == set(_recipient["required"]) == {
    "owner", "grantHash", "observedAt", "maximumExpires", "serviceId", "bootstrapRevision"}
for _key in ("owner", "grantHash", "serviceId", "bootstrapRevision"):
    assert _recipient["properties"][_key] == _inputs[_key]
assert _recipient["properties"]["observedAt"] == _recipient["properties"]["maximumExpires"] == _inputs["expires"]
print("Owner-only invitation lookup and six review fields verified")
