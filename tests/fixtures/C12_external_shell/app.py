import subprocess

x = input()
subprocess.run("echo " + x, shell=True)
