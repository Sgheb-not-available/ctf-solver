import os
import requests


class CTFClient:
    def __init__(self, base_url: str, email: str, password: str):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.token_auth = {}
        self.token_download = ""
        self.group = ""
        self._login(email, password)

    def _login(self, email: str, password: str):
        resp = self.session.post(
            f"{self.base_url}/api/login",
            json={"email": email, "password": password},
        )
        resp.raise_for_status()
        data = resp.json()
        token = data.get("token")
        files_token = data.get("filesToken")
        self.token_auth = {"authorization": f"bearer {token}"}
        self.token_download = f"=&auth={files_token}"
        user_info = self.api_get("currentUser")
        self.group = user_info.get("group", "")

    def api_get(self, path: str) -> dict:
        resp = self.session.get(
            f"{self.base_url}/api/{path}", headers=self.token_auth
        )
        resp.raise_for_status()
        return resp.json()

    def get_challenges(self):
        return self.api_get("challenges")

    def get_challenge_detail(self, challenge_id: int):
        return self.api_get(f"challenges/{challenge_id}")

    def get_solved_ids(self):
        try:
            data = self.api_get("player/unlocks")
            return data.get("solves", [])
        except Exception:
            return []

    def download_file(self, file_url: str, file_path: str):
        if not file_url.lower().startswith("/api/file"):
            return
        with open(file_path, "wb") as f:
            resp = self.session.get(
                f"{self.base_url}{file_url}{self.token_download}"
            )
            f.write(resp.content)

    def submit_flag(self, challenge_id: int, flag: str):
        resp = self.session.post(
            f"{self.base_url}/api/challenges/{challenge_id}/flag",
            json={"flag": flag},
            headers=self.token_auth,
        )
        return resp.json()
