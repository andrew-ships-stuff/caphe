resource "aws_s3_bucket_acl" "public" {
  bucket = "example"
  acl    = "public-read"
}