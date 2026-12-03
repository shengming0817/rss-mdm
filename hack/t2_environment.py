"""Shared worktree and certificate tools used by browser fixtures."""
import subprocess

from dev_environment import Environment, private


def run(*args):
    return subprocess.run(['openssl', *map(str, args)], check=True, capture_output=True, timeout=30).stdout
