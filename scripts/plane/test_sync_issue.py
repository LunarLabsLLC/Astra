import io
import json
import os
import unittest
from unittest.mock import patch

import sync_issue

ISSUE = {
    "number": 37,
    "title": "Example",
    "user": {"login": "reporter"},
    "created_at": "2026-12-01T00:00:00Z",
    "body": "<b>example</b>\nsecond line",
}
ITEM = {
    "external_source": "github",
    "external_id": "ScalaStudios/Astra#37",
    "sequence_id": 1,
    "project": sync_issue.PROJECT,
    "id": "f8a1ded5-dd53-4af6-9f3e-a1ee32ec0533",
}


class SyncIssueTest(unittest.TestCase):
    @patch("sync_issue.subprocess.run")
    @patch("sync_issue.subprocess.check_output", return_value="")
    @patch("sync_issue.plane", return_value=ITEM)
    def test_imported_issue_gets_only_a_backlink(self, plane, comments, post):
        with patch.dict(os.environ, {"PLANE_API_KEY": "test"}):
            sync_issue.sync({"action": "opened", "issue": ISSUE})
        plane.assert_called_once_with(
            "/api/v1/workspaces/scala-suite/projects/1d04a751-7ba2-47af-aa8e-732381209691/"
            "work-items/?external_source=github&external_id=ScalaStudios%2FAstra%2337"
        )
        self.assertIn("--paginate", comments.call_args.args[0])
        self.assertIn("github-actions[bot]", comments.call_args.args[0][-1])
        self.assertIn("repos/LunarLabsLLC/Astra/issues/37/comments", post.call_args.args[0])
        for call in (comments.call_args, post.call_args):
            self.assertNotIn("PLANE_API_KEY", call.kwargs["env"])

    @patch("sync_issue.subprocess.run")
    @patch("sync_issue.subprocess.check_output")
    @patch("sync_issue.plane", side_effect=[None, ITEM, ITEM])
    def test_create_and_reopen(self, plane, comments, post):
        comments.return_value = ""
        sync_issue.sync({"action": "opened", "issue": ISSUE})
        payload = plane.call_args.args[1]
        self.assertEqual(payload["external_id"], ITEM["external_id"])
        self.assertIn("https://github.com/LunarLabsLLC/Astra/issues/37", payload["description_html"])
        self.assertIn("&lt;b&gt;example&lt;/b&gt;<br>second line", payload["description_html"])
        message = post.call_args.args[0][-1].removeprefix("body=")
        self.assertIn("[ASTRA-1]", message)
        self.assertIn(ITEM["id"], message)
        comments.return_value = "Other comment\n" + message.replace("Tracked in Plane as", "See") + "\n"
        sync_issue.sync({"action": "opened", "issue": ISSUE})
        post.assert_called_once()
        self.assertEqual(plane.call_count, 3)
        self.assertEqual(plane.call_args_list[0], plane.call_args_list[2])

    @patch("sync_issue.plane")
    def test_reject_wrong_match(self, plane):
        for field in ("external_id", "external_source", "project"):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                plane.return_value = {**ITEM, field: "unrelated"}
                sync_issue.work_item(ISSUE)
        self.assertEqual(plane.call_count, 3)

    @patch("sync_issue.http.client.HTTPSConnection")
    def test_missing_key_stops_before_network(self, connection):
        with patch.dict(os.environ, {"PLANE_API_KEY": ""}):
            with self.assertRaisesRegex(RuntimeError, "PLANE_API_KEY"):
                sync_issue.sync({"action": "opened", "issue": ISSUE})
        connection.assert_not_called()

    @patch("sync_issue.http.client.HTTPSConnection")
    def test_only_missing_item_is_created(self, connection):
        missing = io.BytesIO()
        missing.status = 404
        created = io.BytesIO(json.dumps(ITEM).encode())
        created.status = 201
        client = connection.return_value
        client.getresponse.side_effect = [missing, created]
        with patch.dict(os.environ, {"PLANE_API_KEY": "test"}):
            sync_issue.work_item({**ISSUE, "body": None, "title": "Setup?secret=example"})
        self.assertEqual([c.args[0] for c in client.request.call_args_list], ["GET", "POST"])
        payload = json.loads(client.request.call_args.kwargs["body"])
        self.assertEqual(payload["name"], "Setup?secret=[redacted]")
        self.assertNotIn("state", payload)

    @patch("sync_issue.http.client.HTTPSConnection")
    def test_null_lookup_is_not_a_missing_item(self, connection):
        response = io.BytesIO(b"null")
        response.status = 200
        client = connection.return_value
        client.getresponse.return_value = response
        with patch.dict(os.environ, {"PLANE_API_KEY": "test"}):
            with self.assertRaisesRegex(RuntimeError, "Invalid Plane"):
                sync_issue.work_item(ISSUE)
        client.request.assert_called_once()

    @patch("sync_issue.http.client.HTTPSConnection")
    def test_failed_lookup_does_not_create(self, connection):
        connection.return_value.getresponse.return_value.status = 429
        with patch.dict("os.environ", {"PLANE_API_KEY": "test"}):
            with self.assertRaisesRegex(RuntimeError, "429"):
                sync_issue.work_item(ISSUE)
        connection.return_value.request.assert_called_once()

    @patch("sync_issue.link")
    @patch("sync_issue.plane")
    def test_state_follows_github(self, plane, link):
        states = {"results": [{"name": n, "id": n} for n in ("Backlog", "Done", "Cancelled")]}
        for action, state, reason, expected in (
            ("closed", "closed", "completed", "Done"),
            ("closed", "closed", "not_planned", "Cancelled"),
            ("closed", "closed", "duplicate", "Cancelled"),
            ("reopened", "open", "reopened", "Backlog"),
        ):
            with self.subTest(reason=reason):
                plane.side_effect = [ITEM, states, ITEM]
                issue = {**ISSUE, "state": state, "state_reason": reason}
                sync_issue.sync({"action": action, "issue": issue})
                self.assertEqual(plane.call_args.args[1], {"state": expected})
                self.assertEqual(plane.call_args.kwargs["method"], "PATCH")
        link.assert_called_once()

    @patch("sync_issue.link")
    @patch("sync_issue.plane", return_value=ITEM)
    def test_comments_are_copied_once_and_bots_skipped(self, plane, link):
        comment = {
            "id": 9,
            "user": {"login": "reporter", "type": "User"},
            "created_at": "2026-12-01T00:00:00Z",
            "html_url": "https://github.com/LunarLabsLLC/Astra/issues/37#issuecomment-9",
            "body": "<i>x</i> otpauth://totp/a?secret=ABC",
        }
        event = {"action": "created", "issue": ISSUE, "comment": comment}
        sync_issue.sync(event)
        payload = plane.call_args.args[1]
        self.assertEqual(payload["external_id"], "ScalaStudios/Astra#issuecomment-9")
        self.assertIn("&lt;i&gt;x&lt;/i&gt;", payload["comment_html"])
        self.assertNotIn("ABC", payload["comment_html"])
        self.assertIn(409, plane.call_args.kwargs["allowed"])
        plane.reset_mock()
        sync_issue.sync({**event, "comment": {**comment, "user": {"login": "x[bot]", "type": "Bot"}}})
        plane.assert_called_once()
        link.assert_not_called()


if __name__ == "__main__":
    unittest.main()
