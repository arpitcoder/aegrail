"""Single source of the package version.

Kept in its own module so that nothing needs to import the package to read
it: `__init__.py` re-exports it, `fleet.py` stamps it onto every shipped
event, and hatchling reads it at build time. It used to be written out in
four places, which is three opportunities for the control plane to be told
a version that was never released.
"""

__version__ = "1.0.0"
