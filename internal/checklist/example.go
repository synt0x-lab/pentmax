package checklist

// Example is a small template written for pentmax, offered by the template
// list as a starting point and never installed by itself. It
// quotes no published methodology: teams bring their own lists through the
// JSON import.
func Example() TemplateInput {
	return TemplateInput{
		Name:        "Web application basics (example)",
		Description: "A short example of a checklist. Replace or extend it with your team's methodology.",
		Content: Content{Sections: []Section{
			{Title: "Preparation", Items: []Item{
				{Title: "Scope and testing window confirmed with the client", Ref: "PREP-1"},
				{Title: "Test accounts for every role received and working", Ref: "PREP-2"},
				{
					Title: "Emergency contact known", Ref: "PREP-3",
					Guidance: "Record the contact in the engagement's **Rules of engagement** before testing starts.",
				},
			}},
			{Title: "Authentication and sessions", Items: []Item{
				{Title: "Login resists password guessing", Ref: "AUTH-1", Guidance: "Look for lockout, throttling or a second factor."},
				{Title: "Session ends on logout and after inactivity", Ref: "AUTH-2"},
				{Title: "Password reset cannot be used to take over an account", Ref: "AUTH-3"},
			}},
			{Title: "Authorization", Items: []Item{
				{
					Title: "Objects of other users cannot be read or changed", Ref: "AUTHZ-1",
					Guidance: "Repeat requests of one account with the identifiers of another account's objects.",
				},
				{Title: "Functions of higher roles cannot be reached", Ref: "AUTHZ-2"},
			}},
			{Title: "Input handling", Items: []Item{
				{Title: "Reflected and stored input is encoded for its context", Ref: "INPUT-1"},
				{Title: "Database queries do not mix data and code", Ref: "INPUT-2"},
				{Title: "File uploads are checked for type, size and storage location", Ref: "INPUT-3"},
			}},
			{Title: "Configuration", Items: []Item{
				{Title: "TLS configuration and security headers reviewed", Ref: "CONF-1"},
				{Title: "Error pages reveal no stack traces or versions", Ref: "CONF-2"},
			}},
		}},
	}
}
