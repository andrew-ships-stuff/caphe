resource "aws_db_instance" "encrypted" {
  identifier        = "example"
  storage_encrypted = true
}