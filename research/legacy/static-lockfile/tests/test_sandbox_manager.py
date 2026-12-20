from backend.sandbox.sandbox_manager import build_probe_command


def test_gvisor_runtime():
    assert "--runtime=runsc" in build_probe_command()


def test_network_disabled():
    assert "--network=none" in build_probe_command()


def test_read_only():
    assert "--read-only" in build_probe_command()


def test_non_root():
    assert "--user=65534:65534" in build_probe_command()


def test_capabilities_removed():
    assert "--cap-drop=ALL" in build_probe_command()


def test_resource_limits():
    command = build_probe_command()
    assert "--memory=128m" in command
    assert "--memory-swap=128m" in command
    assert "--cpus=0.5" in command
    assert "--pids-limit=32" in command


def test_fixed_probe_image():
    assert build_probe_command()[-1] == "hello-world:latest"


def test_no_host_mounts():
    command = build_probe_command()
    assert "--volume" not in command
    assert "--mount" not in command
    assert "--privileged" not in command
