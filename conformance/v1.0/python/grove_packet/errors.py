# SPDX-License-Identifier: Apache-2.0
"""Error type carrying a stable conformance error code."""


class GPError(Exception):
    def __init__(self, code, path="", msg=""):
        Exception.__init__(self, "%s %s %s" % (code, path, msg))
        self.code = code
        self.path = path
        self.msg = msg
