# Free-tier-friendly network:
#   - public subnet + Internet Gateway so the SSM/CloudWatch agents can reach AWS over 443
#     WITHOUT a NAT Gateway (~$32/mo) or VPC interface endpoints (~$7.30/mo each).
#   - the lab-host SG has NO ingress rules at all (default deny), so there is no inbound path
#     to the instance. Management is SSM-only.
# The production variant (private subnets + SSM interface endpoints, no IGW) is documented in
# docs/architecture.md and docs/decisions.md (ADR-002).

resource "aws_vpc" "lab" {
  cidr_block           = "10.20.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "${var.project}-vpc"
  }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = "10.20.10.0/24"
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = true

  tags = {
    Name = "${var.project}-public-a"
  }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id

  tags = {
    Name = "${var.project}-igw"
  }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }

  tags = {
    Name = "${var.project}-public-rt"
  }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "lab_host" {
  name        = "${var.project}-lab-host"
  description = "OOB lab host: deny all ingress; egress only DNS + HTTP(S) for AWS APIs and OS packages"
  vpc_id      = aws_vpc.lab.id

  # No ingress blocks are declared on purpose: default-deny all inbound traffic.

  egress {
    description = "DNS (UDP) to the VPC resolver"
    from_port   = 53
    to_port     = 53
    protocol    = "udp"
    cidr_blocks = [aws_vpc.lab.cidr_block]
  }

  egress {
    description = "DNS (TCP) to the VPC resolver"
    from_port   = 53
    to_port     = 53
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.lab.cidr_block]
  }

  egress {
    description = "HTTPS egress to AWS service endpoints (SSM, S3, CloudWatch, KMS) and OS mirrors"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "HTTP egress for Ubuntu package mirrors (apt over http)"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "${var.project}-lab-host"
  }
}
