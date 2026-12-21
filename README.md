# README

**NOT FOR PRODUCTION USE**

This project is a personal learning exercise and should not be used in a production environment. It is intended for educational purposes only and may contain bugs, security vulnerabilities, or other issues that make it unsuitable for real-world use.

**Project Overview**
this project is meant to be used as a frontend for the Mini SIEM project, a lightweight Security Information and Event Management system, available at <https://github.com/gregoryhugaerts/mini-siem>

**Disclaimer**

By using this project, you acknowledge that you understand it is not intended for production use and may cause unintended consequences. Use at your own risk.

**Running**

The frontend talks to the backend over HTTP, so the two can run on different machines.

| Variable | Purpose |
|---|---|
| `MINI_SIEM_API_URL` | Backend address (default `http://localhost:8000`) |
| `MINI_SIEM_API_KEY` | Must match the backend's `MINI_SIEM_API_KEY` |
| `MINI_SIEM_SECRET_KEY` | Signs login sessions; set it to keep users logged in across restarts |
| `MINI_SIEM_SECURE_COOKIES` | Set to `1` when serving over HTTPS |
| `MINI_SIEM_PAGE_SIZE` | Search results per page (default 50) |

```bash
uv run mini-siem-frontend
```

Log in with an account created by the backend's `mini-siem-users create`. The search box uses the backend's query language; see the [query syntax reference](https://github.com/gregoryhugaerts/mini-siem/blob/main/docs/query-syntax.md).
