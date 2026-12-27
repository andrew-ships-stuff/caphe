resource "aws_ebs_volume" "enc" {
  size      = 20
  encrypted = true
}