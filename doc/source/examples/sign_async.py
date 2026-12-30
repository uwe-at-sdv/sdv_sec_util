import argparse
import asyncio
import sys
from pathlib import Path

from sdv.sec.util.sshsig import ExecutionPolicy, sign_data_async


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("key", type=Path)
    parser.add_argument("message", type=Path)
    args = parser.parse_args()

    policy = ExecutionPolicy(ssh_keygen="ssh-keygen", timeout_sec=60,
                             allow_interaction=True, terminal_only=True)
    signature = await sign_data_async(args.message.read_bytes(), args.key, "example@sdv",
                                      execution_policy=policy)
    sys.stdout.buffer.write(signature)


if __name__ == "__main__":
    asyncio.run(main())
