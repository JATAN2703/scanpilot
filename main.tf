data "aws_caller_identity" "me" {}

data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  name    = var.project
  account = data.aws_caller_identity.me.account_id
  azs     = slice(data.aws_availability_zones.available.names, 0, 2)

  # Learner Lab can't create IAM roles, so every service runs as the existing LabRole.
  lab_role = "arn:aws:iam::${data.aws_caller_identity.me.account_id}:role/LabRole"

  # Built from parts, not from the resource, so the Lambdas and the state machine don't depend on each other.
  state_machine_arn = "arn:aws:states:${var.region}:${data.aws_caller_identity.me.account_id}:stateMachine:${var.project}-pipeline"

  # AWS Academy deactivates the account when more than 10 Lambdas run at once, and it
  # doesn't throttle first. Reserved concurrency is a hard cap per function, so these
  # must add up to 10 or less. A throttled stage is retried by the state machine.
  concurrency = {
    create_job = 1
    get_status = 2 # polled by demo.ps1 and the GitHub Action while a job runs
    start_run  = 1
    stage_stub = 1
    sast       = 1
    triage     = 1
    report     = 1
    pentest    = 1
  }
}
