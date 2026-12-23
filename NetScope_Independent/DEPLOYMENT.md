# GitHub and public demo — zero planned monthly cost

First run the Windows setup and all tests. Keep the application on your own machine until tests pass. Every command below is for the independent project.

## A. Create the GitHub repository

1. Sign into https://github.com and open https://github.com/new.
2. Repository name: NetScope-Independent
3. Description: C++17 offline traffic analyzer with a React/FastAPI dashboard.
4. Select Public if you intend portfolio sharing. Do not initialize with README or .gitignore; these are already included.
5. Choose a license only when you understand and accept its terms; no upstream source or sample is in this package. Preserve dependency notices and project credits.
6. Create repository, copy its HTTPS URL.

In a fresh PowerShell from the independent directory:

    cd D:\NetScope_Independent
    git init
    git add .
    git status --short
    git diff --cached --stat

Confirm that no .venv, node_modules, build binaries, .netscope-data, private packet captures, or secrets were staged. Only test_dpi.pcap (invented synthetic fixture) is intentionally included. Add your name/email to Git configuration only if Git prompts.

    git commit -m "Build independent NetScope traffic analysis dashboard"
    git branch -M main
    git remote add origin https://github.com/YOUR_GITHUB_USERNAME/NetScope-Independent.git
    git push -u origin main

Replace YOUR_GITHUB_USERNAME with your actual account name. Authenticate using Git Credential Manager or GitHub's normal sign-in. Do not paste access tokens into README or chat.

Open the repository's Actions tab. The included workflow builds the C++ engine and frontend and runs tests on Linux and Windows. Watch any failures; the workflow is included but has not been executed on GitHub during package delivery.

## B. Render free web service (sample only)

Official references:
- https://render.com/docs/free
- https://render.com/docs/docker
- https://render.com/docs/web-services

1. Open https://dashboard.render.com and sign in.
2. New > Web Service, connect your GitHub repository, select NetScope-Independent and branch main.
3. Runtime / Language: Docker. Root directory: leave blank since Dockerfile is in repository root. Dockerfile path: ./Dockerfile. Leave Docker command blank so the Dockerfile CMD is used.
4. Choose a new unique service name, for example netscope-independent-demo. Do not add paid disks, workers, databases, custom domains requiring payment, or paid plans.
5. Instance type: **Free**, confirm the displayed cost before creating. If no Free option is available or the service requires charges you do not want, STOP and use local demo or GitHub Pages static screenshots instead.
6. In environment settings, set NETSCOPE_LOCAL_UPLOADS=0. Do not set a fixed PORT (Render supplies it). No external database or API key is required.
7. Health check path: /api/health (optional). Create/deploy web service. Review logs for native compile, native tests, frontend build and startup; the first build can take several minutes.
8. Open the generated HTTPS onrender.com address after deployment completes. Do not assume a URL exists before Render reports it.
9. Select sample capture and YouTube, run; expect 77 processed / 76 forwarded / 1 dropped. Check JSON and filtered PCAP downloads. Public uploads should be disabled; it must reject public upload API requests.

The public server has limited concurrency, rate limits and only a bundled synthetic file. A shared free instance is appropriate only for a portfolio demonstration, not production traffic. Browser history uses ephemeral SQLite; it can disappear when the service restarts or sleeps. No paid persistent disk or external DB is required for this demo.

Render's documented free web services can spin down after 15 idle minutes; the next request may take about a minute. Its included free instance hours (750 per workspace/month) are shared across your free web services, and included build/bandwidth allowances also apply. If you already host other projects in the same workspace, check usage and pause/avoid services if the free quota is exhausted. Free plan terms can change; check the displayed pricing and usage, never enable billed features. This guide targets zero monthly charges within the free allowances; it is not a guarantee of unlimited or permanent free hosting.

## C. Add your live link and portfolio

Once the deployed URL is actually working, add it to README with a screenshot of the successful sample result. Commit and push:

    git add README.md
    git commit -m "Add verified live demo link"
    git push

Do not add the original engine, raw captured traffic, credentials or binaries. If an interviewer sees a cold start, ask them to wait a minute and refresh.

## D. Troubleshoot

- 502 / failed deployment: inspect Render build/start logs; verify Dockerfile is at repository root, image succeeds, and port is provided by Render and bound to 0.0.0.0.
- Local bind failure: stop existing process, or use run.ps1 -Port 8002; don't terminate unrelated processes.
- Engine not ready: build/run setup.ps1 again in a fresh PowerShell with g++ on PATH; confirm build/dpi_engine.exe exists.
- Public upload disabled: expected; select Sample capture.
- Git actions fail: inspect failed build/test and fix before claiming it passes.
- Free allowance: monitor workspace usage and avoid choosing paid plans or disk products.
