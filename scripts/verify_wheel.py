"""Build-independent verification of a clean wheel from outside its checkout."""

import subprocess
import sys
import tempfile
import venv
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    qa = root / ".qa"
    qa.mkdir(exist_ok=True)
    wheels = list((root / "dist").glob("*.whl"))
    assert len(wheels) == 1, "Expected one current wheel."
    with tempfile.TemporaryDirectory(prefix="wheel-", dir=qa) as temporary:
        environment = Path(temporary)
        venv.EnvBuilder(with_pip=True).create(environment)
        python = environment / "bin/python"
        subprocess.run(
            [
                str(python),
                "-m",
                "pip",
                "--disable-pip-version-check",
                "install",
                "--constraint",
                str(root / "requirements-dev.txt"),
                str(wheels[0]),
            ],
            check=True,
            cwd=root.parent,
        )
        probe = (
            "import auth_service, pathlib, sys; "
            "p=pathlib.Path(auth_service.__file__).resolve(); "
            "assert 'site-packages' in p.parts; "
            "assert p.is_relative_to(pathlib.Path(sys.prefix)); "
            "print('PASS: isolated installed import')"
        )
        subprocess.run([str(python), "-I", "-c", probe], check=True, cwd=root.parent)
        subprocess.run(
            [str(environment / "bin/auth-service"), "--version"],
            check=True,
            cwd=root.parent,
        )
        subprocess.run(
            [str(python), "-I", "-m", "auth_service", "--version"],
            check=True,
            cwd=root.parent,
        )
        subprocess.run([str(python), "-m", "pip", "check"], check=True, cwd=root.parent)
        subprocess.run(
            [
                sys.executable,
                str(root / "scripts/demo.py"),
                "--python",
                str(python),
                "--output",
                str(qa / "wheel-demo.txt"),
            ],
            check=True,
            cwd=root.parent,
        )
    print(
        "PASS: clean installed wheel, both entry points "
        "and real loopback API outside checkout"
    )


if __name__ == "__main__":
    main()
