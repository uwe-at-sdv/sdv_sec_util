import argparse

from sdv.sec.util.sshsig import ExecutionPolicy, sign_data, verify_data

parser = argparse.ArgumentParser()
parser.add_argument("key")
parser.add_argument("allowed_signers")
args = parser.parse_args()

policy = ExecutionPolicy(ssh_keygen="ssh-keygen", timeout_sec=10)
namespace = "example@sdv"
message = b"port=8443\n"
signature = sign_data(message, args.key, namespace, execution_policy=policy)

for candidate in (message, b"port=8080\n"):
    accepted = verify_data(candidate, signature, "alice", args.allowed_signers,
                           namespace, execution_policy=policy)
    print(candidate.strip().decode(), accepted)
