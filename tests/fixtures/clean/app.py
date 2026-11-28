import hashlib, subprocess, yaml
subprocess.run(["ls", "-l"], shell=False)
print(hashlib.sha256(b"hello").hexdigest())
config = yaml.safe_load(open("c.yaml"))
