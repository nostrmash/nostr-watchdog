#!/bin/sh
# Decide whether this job may upload the production Worker.
#
# Prints one word on stdout: deploy, skip, or refuse.
# A skip is a successful no-op (an older queued SHA, or the other workflow
# has not finished). A refuse is an emergency dispatch that is not explicit.
#
# Required environment:
#   TARGET_SHA          commit to upload
#   MAIN_SHA            current origin/main
#   LIVE_SHA            revision annotation now serving, or empty
#   LIVE_IS_ANCESTOR    yes when LIVE_SHA is an ancestor of TARGET_SHA
#                       (or they are equal). no otherwise. empty when LIVE_SHA
#                       is empty.
#   CI_CONCLUSION       success, failure, cancelled, or pending
#   SCAN_CONCLUSION     success, failure, cancelled, or pending
#   TRIGGER             workflow_run or workflow_dispatch
#   EMERGENCY           true or false
#   EMERGENCY_REASON    required when EMERGENCY is true
set -u

target=${TARGET_SHA:-}
main=${MAIN_SHA:-}
live=${LIVE_SHA:-}
ancestor=${LIVE_IS_ANCESTOR:-}
ci=${CI_CONCLUSION:-pending}
scan=${SCAN_CONCLUSION:-pending}
trigger=${TRIGGER:-}
emergency=${EMERGENCY:-false}
reason=${EMERGENCY_REASON:-}

if [ -z "$target" ]; then
  echo refuse
  exit 0
fi

if [ "$emergency" = "true" ]; then
  if [ "$trigger" != "workflow_dispatch" ] || [ -z "$reason" ]; then
    echo refuse
    exit 0
  fi
else
  if [ "$trigger" = "workflow_dispatch" ]; then
    echo refuse
    exit 0
  fi
  if [ "$ci" != "success" ] || [ "$scan" != "success" ]; then
    echo skip
    exit 0
  fi
  if [ "$target" != "$main" ]; then
    echo skip
    exit 0
  fi
fi

if [ -n "$live" ] && [ "$live" != "$target" ] && [ "$ancestor" != "yes" ]; then
  echo skip
  exit 0
fi

echo deploy
exit 0
