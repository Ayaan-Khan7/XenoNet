"""VirtualBox lab tooling (Milestone 6).

Generates LABELLED traffic between this machine and ONE lab VM so the ML models
can be evaluated on traffic XenoNet itself measured, with known ground truth.

Safety: every target is checked by guard.check_lab_target() – it must be an IP
inside XENONET_LAB_CIDRS (default: the VirtualBox host-only network
192.168.56.0/24) on a network directly attached to this machine, and never this
machine itself. Each scenario has hard caps on ports, attempts, rate and duration.
This is a test-traffic generator for your own lab VM, not a general tool.
"""
