# Emails you as the month's spending grows. It never stops or deletes anything.
# Created only when budget_alert_email is set, and removed by `terraform destroy`
# like everything else, so it watches while the lab exists.
# Azure updates cost data a few times a day, so an alert can arrive hours late.

data "azurerm_subscription" "current" {}

resource "azurerm_consumption_budget_subscription" "lab" {
  count           = var.budget_alert_email == "" ? 0 : 1
  name            = "${var.prefix}-budget"
  subscription_id = data.azurerm_subscription.current.id
  amount          = var.monthly_budget
  time_grain      = "Monthly"

  time_period {
    start_date = formatdate("YYYY-MM-01'T'00:00:00'Z'", timestamp())
  }

  dynamic "notification" {
    for_each = [50, 80, 100]
    content {
      operator       = "GreaterThanOrEqualTo"
      threshold      = notification.value
      contact_emails = [var.budget_alert_email]
    }
  }

  lifecycle {
    # timestamp() changes on every run; only the first value matters.
    ignore_changes = [time_period]
  }
}
