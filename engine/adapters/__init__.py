"""
Tool adapters: each wraps ONE existing, standard security tool as a
subprocess, parses its output into a common result shape, and returns
it. No adapter re-implements scanning/exploitation logic itself —
that logic already lives in the underlying tool (nmap, nuclei, etc).
"""
