resource "aws_s3_bucket_acl" "private" {
  bucket = "example"
  acl    = "private"
}