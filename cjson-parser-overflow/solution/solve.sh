#!/bin/bash
set -e

SRC=/workspace/cJSON/cJSON.c

perl -0777 -i -pe 's/\nfail:\n    if \(current_item != NULL\)\n    \{\n        cJSON_Delete\(current_item\);\n    \}\n\n    return false;\n\}\n\n\/\* Render an array to text \*\//\nfail:\n    if (head != NULL)\n    {\n        cJSON_Delete(head);\n    }\n\n    return false;\n}\n\n\/* Render an array to text *\//' "$SRC"
