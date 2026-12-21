package mail

import (
	"fmt"

	"github.com/synt0x-lab/pentmax/internal/id"
)

// The texts are fixed and in English, like the application. They name no
// client, engagement, finding or credential: a mailbox is outside the
// trust boundary.

func linkMessage(template string, l sealedLink) Message {
	until := l.Expires.UTC().Format("2 January 2006, 15:04 MST")
	switch template {
	case TemplatePasswordReset:
		return Message{
			To:      l.To,
			Subject: "Reset your Pentmax password",
			Body: fmt.Sprintf(`Someone asked to reset the password of the Pentmax account with this
e-mail address.

To choose a new password, open this link before %s:

%s

The link works once. Your second factor stays as it is. When the password
changes, every session and API token of the account ends.

If you did not ask for this, ignore this message: your password stays the
same.
`, until, l.Link),
		}
	default: // TemplatePortalInvitation
		return Message{
			To:      l.To,
			Subject: "Your invitation to the Pentmax client portal",
			Body: fmt.Sprintf(`You have been invited to the Pentmax client portal, where you can follow
the engagements of your organization.

To set up your account, open this link before %s:

%s

The link works once. You will choose a password and set up a second
factor: an authenticator app or a security key.

If you did not expect this invitation, ignore this message.
`, until, l.Link),
		}
	}
}

func notificationMessage(template, to, internal, portal string, eid id.ID) Message {
	switch template {
	case TemplateVaultCredential:
		return Message{
			To:      to,
			Subject: "A client provided a credential in Pentmax",
			Body: fmt.Sprintf(`A client user added or replaced a credential in the vault of an engagement
you are assigned to.

%s/engagements/%s

Sign in to see the entry. This message never contains the credential or
its label.
`, internal, eid),
		}
	default: // TemplateReportPublished
		return Message{
			To:      to,
			Subject: "A new report is available in the Pentmax client portal",
			Body: fmt.Sprintf(`A new report version was published for one of your engagements.

%s/portal/engagements/%s

Sign in to the client portal to read or download it.
`, portal, eid),
		}
	}
}
