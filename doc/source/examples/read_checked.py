from sdv.sec.util.files import open_checked

with open_checked("/etc/passwd") as stream:
    entries = sum(1 for line in stream if line.strip())

print("Local passwd entries:", entries)
