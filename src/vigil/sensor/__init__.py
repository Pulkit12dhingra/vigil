"""Deception sensor (Phase 4): honeypot decoys, canary tokens, attacker detection.

Everything here is defensive and passive-aggressive at most: it observes who
touches the decoys and classifies them. It never attacks back and never blocks
anyone on its own — containment is staged for a human to approve.
"""
