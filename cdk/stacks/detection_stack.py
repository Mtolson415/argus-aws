"""Detection stack for the OOB management + detection lab.

Ownership boundary (docs/decisions.md ADR-004):
  - Terraform owns the foundation (VPC, IAM, CloudTrail, S3, log groups, EC2).
  - CDK (this stack) owns detection: EventBridge rules, Lambda handlers, SNS alerting,
    DynamoDB evidence tables, and the scheduled compliance scan.
  - Terraform publishes values to SSM Parameter Store; CDK reads them at deploy time.

Deploy after Terraform:  cd cdk && cdk deploy
Optional alert email:    ALERT_EMAIL=you@example.com cdk deploy
"""
from __future__ import annotations

from pathlib import Path

import aws_cdk as cdk
from aws_cdk import (
    CfnOutput,
    Duration,
    RemovalPolicy,
    Stack,
    aws_dynamodb as dynamodb,
    aws_events as events,
    aws_events_targets as targets,
    aws_iam as iam,
    aws_lambda as lambda_,
    aws_logs as logs,
    aws_sns as sns,
    aws_sns_subscriptions as sns_subscriptions,
    aws_ssm as ssm,
)
from constructs import Construct

LAMBDA_DIR = Path(__file__).resolve().parent.parent / "lambdas"
CLOUDTRAIL_DETAIL_TYPE = "AWS API Call via CloudTrail"
CONSOLE_SIGNIN_DETAIL_TYPE = "AWS Console Sign In via CloudTrail"


class DetectionStack(Stack):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        alert_email: str | None = None,
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # --- Evidence + state tables (on-demand DynamoDB stays in the free tier) ---
        findings_table = dynamodb.Table(
            self,
            "FindingsTable",
            table_name="oob-lab-findings",
            partition_key=dynamodb.Attribute(name="finding_id", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="detected_at", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            time_to_live_attribute="expires_at",
            removal_policy=RemovalPolicy.DESTROY,
        )

        baseline_table = dynamodb.Table(
            self,
            "LoginBaselineTable",
            table_name="oob-lab-login-baseline",
            partition_key=dynamodb.Attribute(name="username", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.DESTROY,
        )

        # --- Alerting ---
        topic = sns.Topic(
            self,
            "AlertTopic",
            topic_name="oob-lab-alerts",
            display_name="OOB lab security alerts",
        )
        if alert_email:
            topic.add_subscription(sns_subscriptions.EmailSubscription(alert_email))

        common_env = {
            "FINDINGS_TABLE": findings_table.table_name,
            "ALERT_TOPIC_ARN": topic.topic_arn,
        }

        def lambda_log_group(construct_id: str, function_name: str) -> logs.LogGroup:
            return logs.LogGroup(
                self,
                construct_id,
                log_group_name=f"/aws/lambda/{function_name}",
                retention=logs.RetentionDays.ONE_WEEK,
                removal_policy=RemovalPolicy.DESTROY,
            )

        # --- Lambda: generic finding normalizer ---
        notify_fn = lambda_.Function(
            self,
            "NotifyFindingFn",
            function_name="oob-lab-notify-finding",
            description="Normalize CloudTrail EventBridge matches into findings (DynamoDB + SNS)",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="handler.handler",
            code=lambda_.Code.from_asset(str(LAMBDA_DIR / "notify_finding")),
            timeout=Duration.seconds(30),
            memory_size=128,
            environment=common_env,
            log_group=lambda_log_group("NotifyFindingLogGroup", "oob-lab-notify-finding"),
        )
        findings_table.grant_write_data(notify_fn)
        topic.grant_publish(notify_fn)

        # --- Lambda: console-login anomaly (impossible-travel proxy) ---
        login_fn = lambda_.Function(
            self,
            "LoginAnomalyFn",
            function_name="oob-lab-login-anomaly",
            description="Detect console logins from a new source IP within a short window",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="handler.handler",
            code=lambda_.Code.from_asset(str(LAMBDA_DIR / "login_anomaly")),
            timeout=Duration.seconds(30),
            memory_size=128,
            environment={
                **common_env,
                "BASELINE_TABLE": baseline_table.table_name,
                "WINDOW_SECONDS": "3600",
            },
            log_group=lambda_log_group("LoginAnomalyLogGroup", "oob-lab-login-anomaly"),
        )
        baseline_table.grant_read_write_data(login_fn)
        findings_table.grant_write_data(login_fn)
        topic.grant_publish(login_fn)

        # --- EventBridge rules on CloudTrail management events (no trail polling, no paid SIEM) ---
        def api_rule(
            construct_id: str,
            *,
            description: str,
            service: str,
            event_names: list[str],
            target_fn: lambda_.IFunction,
        ) -> events.Rule:
            return events.Rule(
                self,
                construct_id,
                description=description,
                event_pattern=events.EventPattern(
                    source=[service],
                    detail_type=[CLOUDTRAIL_DETAIL_TYPE],
                    detail={"eventName": event_names},
                ),
                targets=[targets.LambdaFunction(target_fn)],
            )

        api_rule(
            "RuleIamAccessKeyOrLoginProfileCreated",
            description="IAM access key or console login profile created/modified",
            service="aws.iam",
            event_names=["CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile"],
            target_fn=notify_fn,
        )

        api_rule(
            "RuleIamPrivilegeEscalationPolicyWrite",
            description="IAM policy attachment/inline policy write (privilege escalation path)",
            service="aws.iam",
            event_names=[
                "AttachUserPolicy",
                "AttachRolePolicy",
                "AttachGroupPolicy",
                "PutUserPolicy",
                "PutRolePolicy",
                "PutGroupPolicy",
                "CreatePolicyVersion",
                "SetDefaultPolicyVersion",
                "AddUserToGroup",
                "UpdateAssumeRolePolicy",
            ],
            target_fn=notify_fn,
        )

        api_rule(
            "RuleCloudTrailTampering",
            description="CloudTrail logging stop/delete/update/selector changes",
            service="aws.cloudtrail",
            event_names=["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"],
            target_fn=notify_fn,
        )

        api_rule(
            "RuleSsmSessionStarted",
            description="SSM Session Manager StartSession call",
            service="aws.ssm",
            event_names=["StartSession"],
            target_fn=notify_fn,
        )

        api_rule(
            "RuleS3BucketAccessControlsModified",
            description="S3 bucket policy/ACL/public-access-block changes",
            service="aws.s3",
            event_names=[
                "PutBucketPolicy",
                "DeleteBucketPolicy",
                "DeletePublicAccessBlock",
                "PutBucketAcl",
            ],
            target_fn=notify_fn,
        )

        events.Rule(
            self,
            "RuleRootConsoleLogin",
            description="AWS root user console sign-in (success or failure)",
            event_pattern=events.EventPattern(
                source=["aws.signin"],
                detail_type=[CONSOLE_SIGNIN_DETAIL_TYPE],
                detail={"userIdentity": {"type": ["Root"]}},
            ),
            targets=[targets.LambdaFunction(notify_fn)],
        )

        events.Rule(
            self,
            "RuleConsoleLoginAnomaly",
            description="Console sign-in baseline / rapid source IP change",
            event_pattern=events.EventPattern(
                source=["aws.signin"],
                detail_type=[CONSOLE_SIGNIN_DETAIL_TYPE],
            ),
            targets=[targets.LambdaFunction(login_fn)],
        )

        # --- Scheduled compliance scan (free-tier stand-in for Config/Security Hub) ---
        log_bucket = ssm.StringParameter.value_for_string_parameter(self, "/oob/lab/log-bucket")
        trail_name = ssm.StringParameter.value_for_string_parameter(self, "/oob/lab/trail-name")

        compliance_fn = lambda_.Function(
            self,
            "ComplianceScanFn",
            function_name="oob-lab-compliance-scan",
            description="Daily checks: CloudTrail logging, S3 public access block, open admin ports, root MFA",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="handler.handler",
            code=lambda_.Code.from_asset(str(LAMBDA_DIR / "compliance_scan")),
            timeout=Duration.seconds(60),
            memory_size=128,
            environment={
                **common_env,
                "LOG_BUCKET": log_bucket,
                "TRAIL_NAME": trail_name,
            },
            log_group=lambda_log_group("ComplianceScanLogGroup", "oob-lab-compliance-scan"),
        )
        findings_table.grant_write_data(compliance_fn)
        topic.grant_publish(compliance_fn)
        compliance_fn.add_to_role_policy(
            iam.PolicyStatement(
                actions=[
                    "cloudtrail:GetTrailStatus",
                    "cloudtrail:DescribeTrails",
                    "s3:GetBucketPublicAccessBlock",
                    "s3:GetBucketPolicyStatus",
                    "ec2:DescribeSecurityGroups",
                    "iam:GetAccountSummary",
                ],
                resources=["*"],
            )
        )

        events.Rule(
            self,
            "RuleDailyComplianceScan",
            description="Run the OOB lab compliance scan once a day",
            schedule=events.Schedule.rate(Duration.days(1)),
            targets=[targets.LambdaFunction(compliance_fn)],
        )

        # --- Outputs ---
        CfnOutput(self, "AlertTopicArn", value=topic.topic_arn)
        CfnOutput(self, "FindingsTableName", value=findings_table.table_name)
        CfnOutput(self, "LoginBaselineTableName", value=baseline_table.table_name)
        CfnOutput(self, "NotifyFindingFunctionName", value=notify_fn.function_name)
        CfnOutput(self, "LoginAnomalyFunctionName", value=login_fn.function_name)
        CfnOutput(self, "ComplianceScanFunctionName", value=compliance_fn.function_name)
