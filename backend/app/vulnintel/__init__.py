"""Vulnerability intelligence: which WordPress components on a website are vulnerable, outdated or unsupported.

``providers``: one adapter per source (wordpress.org releases, Wordfence Intelligence, NVD). Each fails on its own:
a failed source is recorded and reported, the others still run.
``service``: daily refresh of the sources, classification of every detected component, persisted findings.
``versions``: version comparison and affected-range matching.
"""
