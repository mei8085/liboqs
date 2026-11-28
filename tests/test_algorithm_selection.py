# SPDX-License-Identifier: MIT
"""Driver for the joint algorithm selection C test binary.

The behavioral assertions live in tests/test_algorithm_selection.c so they
run against the exact enabled set of any build configuration; this module
only locates and executes that binary through the standard helpers.
"""

import helpers
import pytest


@helpers.filtered_test
def test_algorithm_selection_binary():
    executable = helpers.path_to_executable('test_algorithm_selection')
    helpers.run_subprocess([executable])


if __name__ == "__main__":
    import sys
    pytest.main(sys.argv)
