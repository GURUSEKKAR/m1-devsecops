# M1 DevSecOps Pipeline

A Jenkins pipeline that builds a Docker image, checks it for security issues and decides whether to deploy it to AWS EC2. Developers can review the findings and suggested fixes in a single HTML report, including when the release is blocked.

[Pipeline definition](Jenkinsfile) · [Terraform infrastructure](main.tf) · [Remediation client](ai_remediation.py) · [Report generator](generate_report.py)

## Release workflow

```mermaid
flowchart TD
    A[GitHub push] --> B[Jenkins checkout and Docker build]
    B --> C[Trivy image scan]
    B --> D[npm audit]
    B --> E[SonarQube analysis]
    C --> F{Critical findings?}
    D --> F
    E --> F
    F -->|Yes| G[Block release]
    F -->|No| H[Push image to Docker Hub]
    H --> I[Deploy to EC2 and check readiness]
    I --> J[OWASP ZAP baseline]
    G --> K[Request fix suggestions]
    J --> K
    K --> L[Publish HTML report in Jenkins]
```

The [Jenkinsfile](Jenkinsfile) runs three checks in parallel before publishing an image.

| Check | Input | How Jenkins uses the result |
| --- | --- | --- |
| Trivy | Built container image | Counts high and critical findings with available fixes. |
| npm audit | Dependencies in [src/package.json](src/package.json) | Converts the audit output into the dependency report format used by the gate. The stage is labeled OWASP DC. |
| SonarQube | Application source in [src/](src/) | Counts blocker and critical issues. A failed quality gate also blocks the release. |

**If the gate blocks a release**, Jenkins skips the image push, deployment and ZAP scan. It continues to the remediation and reporting stages. High findings alone do not block release.

**If the gate passes**, Jenkins publishes build-number and `latest` tags, deploys the application container to EC2 and checks that it responds. The ZAP baseline runs after deployment, so its alerts appear in the report for review.

Some scan errors are logged and skipped. Check the individual stage logs and archived reports for missing results before relying on a passing gate.

## Run the sample application locally

The [Express application](src/index.js) runs independently of Jenkins, AWS and the AI service. It uses in-memory demo data. Use a local development environment with Node.js and npm.

```sh
cd src
npm install
npm start
```

In another terminal, check the service.

```sh
curl -fsS http://localhost:8080/health
```

The expected response is `{"status":"ok"}`. Open [the local application](http://localhost:8080/) to view the demo. Restarting the process resets its in-memory data.

To run the container instead, stop the local server and run these commands from the repository root.

```sh
docker build -t m1-app:local .
docker run --rm -p 127.0.0.1:8080:8080 m1-app:local
```

The [Dockerfile](Dockerfile) installs production dependencies in a separate build stage and runs the application as a non-root user.

## From scanner output to suggested fixes

[ai_remediation.py](ai_remediation.py) combines the pre-deployment scan results with any ZAP findings, orders them by severity and sends up to 25 findings to an external FastAPI service. Each request includes the scanner, severity, finding identifier, description and available package or file context.

The Code Llama service runs separately. Jenkins checks `GET /health` before the Python client calls `POST /remediate`. If the health check fails, Jenkins records `ai_unavailable`. Review the original scan artifacts in that case. The model's suggestions are for developer review and never modify the source automatically.

| Build artifact | Contents |
| --- | --- |
| `unified-scan-report.json` | Collected Trivy, dependency and SonarQube results |
| `zap-report.json` and `zap-report.html` | Baseline results for the deployed service, when available |
| `ai-remediation-results.json` | Processed findings and remediation responses or fallback status |
| `unified-security-report.html` | HTML summary published as **M1 Security Report** in Jenkins |

To regenerate the report offline, download a build's `ai-remediation-results.json` into the repository root and run the following command with Python 3.

```sh
python3 generate_report.py
```

Open `unified-security-report.html` locally. This step uses the saved results without contacting the model or deploying the application.

## Infrastructure and configuration

- **AWS.** [main.tf](main.tf) defines networking and separate EC2 instances for Jenkins and the application. [variables.tf](variables.tf) lists the required inputs. Review the region, AMIs, access rules and instance capacity before provisioning resources.
- **Jenkins.** [user_data_jenkins.sh](user_data_jenkins.sh) bootstraps the build host. [jenkins-casc.yaml](jenkins-casc.yaml) defines the pipeline job, repository and branch. Verify the agent has Docker, Trivy, npm, SonarScanner, Python 3 and `requests`, plus the plugins used by the pipeline.
- **Environment.** Configure the image destination, application host, SonarQube installation, AI service URL and notification settings for your own environment. Use fresh credentials from a secret manager or Jenkins credentials store. Keep local variable files, keys and Terraform state out of version control.

> [!IMPORTANT]
> The Jenkins job watches `main`. A push can publish an image, replace the running application container and send a notification. Use an isolated environment you control for end-to-end runs. The local demo and offline report commands do not require cloud resources.
