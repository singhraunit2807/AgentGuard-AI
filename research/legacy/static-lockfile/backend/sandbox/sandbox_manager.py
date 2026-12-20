import json
import subprocess
import uuid


def build_probe_command():
    name = "agentguard-probe-" + uuid.uuid4().hex

    return [
        "sudo", "-n", "/usr/bin/docker", "run",
        "--name", name,
        "--rm",
        "--pull=never",
        "--runtime=runsc",
        "--network=none",
        "--read-only",
        "--user=65534:65534",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=128m",
        "--memory-swap=128m",
        "--cpus=0.5",
        "--pids-limit=32",
        "hello-world:latest"
    ]


def run_sandbox_probe():
    command = build_probe_command()
    name = command[command.index("--name") + 1]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=30,
            shell=False
        )

        success = (
            result.returncode == 0
            and "Hello from Docker!" in result.stdout
        )

        return {
            "status": "SUCCESS" if success else "FAILED",
            "runtime": "runsc",
            "output": result.stdout,
            "error": result.stderr,
            "execution_enabled": False
        }

    except (subprocess.TimeoutExpired, OSError):
        try:
            subprocess.run(
                ["sudo", "-n", "/usr/bin/docker",
                 "rm", "-f", name],
                capture_output=True,
                timeout=10,
                shell=False
            )
        except (subprocess.TimeoutExpired, OSError):
            pass

        return {
            "status": "FAILED",
            "reason": "Sandbox timeout or unavailable; check cleanup",
            "container": name,
            "execution_enabled": False
        }


if __name__ == "__main__":
    report = run_sandbox_probe()
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["status"] == "SUCCESS" else 1)
