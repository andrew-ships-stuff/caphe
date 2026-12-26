package sqsworker

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
)

type AWSClient struct{ client *sqs.Client }

func NewAWSClient(ctx context.Context, region string) (*AWSClient, error) {
	options := []func(*config.LoadOptions) error{}
	if region != "" {
		options = append(options, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, options...)
	if err != nil {
		return nil, err
	}
	return &AWSClient{client: sqs.NewFromConfig(cfg)}, nil
}

func (c *AWSClient) Send(ctx context.Context, queueURL string, body []byte, groupID, dedupID string) error {
	input := &sqs.SendMessageInput{QueueUrl: aws.String(queueURL), MessageBody: aws.String(string(body))}
	if groupID != "" {
		input.MessageGroupId = aws.String(groupID)
		input.MessageDeduplicationId = aws.String(dedupID)
	}
	_, err := c.client.SendMessage(ctx, input)
	return err
}

func (c *AWSClient) Receive(ctx context.Context, queueURL string, count, waitSeconds, visibilitySeconds int32) ([]Message, error) {
	output, err := c.client.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{QueueUrl: aws.String(queueURL), MaxNumberOfMessages: count, WaitTimeSeconds: waitSeconds, VisibilityTimeout: visibilitySeconds})
	if err != nil {
		return nil, err
	}
	messages := make([]Message, 0, len(output.Messages))
	for _, item := range output.Messages {
		messages = append(messages, Message{Body: []byte(aws.ToString(item.Body)), ReceiptHandle: aws.ToString(item.ReceiptHandle)})
	}
	return messages, nil
}

func (c *AWSClient) Delete(ctx context.Context, queueURL, receiptHandle string) error {
	_, err := c.client.DeleteMessage(ctx, &sqs.DeleteMessageInput{QueueUrl: aws.String(queueURL), ReceiptHandle: aws.String(receiptHandle)})
	return err
}

func (c *AWSClient) Extend(ctx context.Context, queueURL, receiptHandle string, seconds int32) error {
	_, err := c.client.ChangeMessageVisibility(ctx, &sqs.ChangeMessageVisibilityInput{QueueUrl: aws.String(queueURL), ReceiptHandle: aws.String(receiptHandle), VisibilityTimeout: seconds})
	return err
}
