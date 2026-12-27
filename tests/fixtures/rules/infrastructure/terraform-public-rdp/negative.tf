resource "aws_security_group_rule" "private_rdp" {
  type = "ingress"
  from_port = 3389
  to_port = 3389
  protocol = "tcp"
  cidr_blocks = ["10.0.0.0/8"]
  security_group_id = "sg-example"
}