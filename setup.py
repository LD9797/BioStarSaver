import os
import sys

from setuptools import setup
import py2exe

setup(
    console=["biostar_watchdog.py"],
    data_files=[
        ("", ["spoof-date.js", os.path.join(sys.prefix, "vcruntime140.dll")]),
    ],
)
