"""
methods — Kernel-level code injection toolkits.

Packages:
  Bios      — BIOS firmware patching (Legacy + UEFI, 100+ variants)
  Windows   — Windows driver PE-section / IAT injection
  WiFi      — WiFi chipset-level firmware packet filtering
"""

from . import Bios, Windows, WiFi

__all__ = ['Bios', 'Windows', 'WiFi']
