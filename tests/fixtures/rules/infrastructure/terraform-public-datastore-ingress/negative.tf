resource "aws_security_group_rule" "db_private" {
  type = "ingress"
  from_port = 5432
  to_port = 5432
  protocol = "tcp"
  cidr_blocks = ["10.0.0.0/8"]
}