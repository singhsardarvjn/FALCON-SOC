#!/usr/bin/env python3
"""Falcon SOC launcher:  python falcon.py serve | analyze | demo | validate-rules | verify | runs | list-rules"""
import sys

from falcon_soc.cli import main

if __name__ == "__main__":
    sys.exit(main())
