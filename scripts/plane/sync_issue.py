import html
import http.client
import json
import os
import re
import subprocess
from pathlib import Path
from urllib.parse import urlencode
from uuid import UUID

REPO = "LunarLabsLLC/Astra"
IMPORTED_REPO = "ScalaStudios/Astra"
PROJECT = "1d04a751-7ba2-47af-aa8e-732381209691"
HOST = "plane.scala.gg"
BASE = f"/api/v1/workspaces/scala-suite/projects/{PROJECT}"
ITEMS = f"{BASE}/work-items/"


def plane(path, payload=None, method=None, allowed=(200, 201)):
    key = os.environ.get("PLANE_API_KEY")
    if not key:
        raise RuntimeError("Configure the PLANE_API_KEY repository secret")
    connection = http.client.HTTPSConnection(HOST, timeout=30)
    try:
        connection.request(
            method or ("GET" if payload is None else "POST"),
            path,
            body=json.dumps(payload) if payload is not None else None,
            headers={"X-API-Key": key, "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        if payload is None and response.status == 404:
            return None
        if response.status not in allowed:
            raise RuntimeError(f"Plane returned HTTP {response.status}")
        item = json.load(response)
        if not isinstance(item, dict):
            raise RuntimeError("Invalid Plane work item response")
        return item
    finally:
        connection.close()


def work_item(issue):
    number = int(issue["number"])
    source = {"external_source": "github", "external_id": f"{IMPORTED_REPO}#{number}"}
    item = plane(ITEMS + "?" + urlencode(source))
    if item is None:
        url = f"https://github.com/{REPO}/issues/{number}"
        author = html.escape(issue["user"]["login"])
        body = html.escape(redact_setup_keys(issue["body"] or "")).replace("\n", "<br>")
        item = plane(ITEMS, {
            **source,
            "name": redact_setup_keys(issue["title"]),
            "description_html": (
                f'<p><a href="{url}">GitHub #{number}</a> · '
                f'Opened by @{author} on {issue["created_at"]}</p><p>{body}</p>'
            ),
        })
    if item.get("project") != PROJECT or any(item.get(k) != v for k, v in source.items()):
        raise RuntimeError("Plane returned an unrelated work item")
    return item


def set_state(item, issue):
    if issue["state"] == "open":
        name = "Backlog"
    else:
        name = "Done" if issue["state_reason"] == "completed" else "Cancelled"
    states = {state["name"]: state["id"] for state in plane(f"{BASE}/states/")["results"]}
    plane(f'{ITEMS}{UUID(item["id"])}/', {"state": states[name]}, method="PATCH")


def add_comment(item, comment):
    if comment["user"]["type"] == "Bot":
        return
    number = int(comment["id"])
    author = html.escape(comment["user"]["login"])
    body = html.escape(redact_setup_keys(comment["body"] or "")).replace("\n", "<br>")
    plane(f'{ITEMS}{UUID(item["id"])}/comments/', {
        "external_source": "github",
        "external_id": f"{IMPORTED_REPO}#issuecomment-{number}",
        "comment_html": (
            f'<p><a href="{html.escape(comment["html_url"])}">GitHub comment</a> · '
            f'{author} · {comment["created_at"]}</p><p>{body}</p>'
        ),
    }, allowed=(200, 201, 409))


def redact_setup_keys(text):
    return re.sub(r"(?i)([?&](?:secret|data)=)[^&\s<>\"']+", r"\1[redacted]", text)


def link(item, issue):
    identifier = f'ASTRA-{int(item["sequence_id"])}'
    url = f'https://{HOST}/scala-suite/projects/{PROJECT}/issues/{UUID(item["id"])}'
    message = f"Tracked in Plane as [{identifier}]({url})."
    path = f'repos/{REPO}/issues/{int(issue["number"])}/comments'
    gh = ["gh", "api", path]
    env = {k: v for k, v in os.environ.items() if k != "PLANE_API_KEY"}
    replies = subprocess.check_output(
        [*gh, "--paginate", "--jq", '.[] | select(.user.login == "github-actions[bot]") | .body'],
        text=True, env=env,
    )
    if url not in replies:
        subprocess.run([*gh, "--silent", "-f", "body=" + message], check=True, env=env)


def sync(event):
    issue = event["issue"]
    item = work_item(issue)
    if "comment" in event:
        add_comment(item, event["comment"])
        return
    if event["action"] in ("closed", "reopened"):
        set_state(item, issue)
    if event["action"] in ("opened", "reopened"):
        link(item, issue)


if __name__ == "__main__":
    sync(json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text()))
