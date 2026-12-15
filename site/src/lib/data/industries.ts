// The "Who it's for" columns in the footer. Each group is one column: add,
// remove or move an industry by editing its group's `industries` list. The
// footer lays out four columns on desktop, so keep four groups (or change
// the column count on `.who` in app.css).
//
// Keep `risk` to what CCPG actually detects: keys and tokens, `.env` and
// credential files, connection strings, emails, and the opt-in card, SSN and
// phone detectors.

export interface Industry {
	name: string;
	risk: string;
}

export interface IndustryGroup {
	title: string;
	industries: Industry[];
}

export const industryGroups: IndustryGroup[] = [
	{
		title: 'Healthcare',
		industries: [
			{
				name: 'Doctors who vibe code',
				risk: 'Scheduling scripts and patient trackers built over real exports, with emails and phone numbers in them.'
			},
			{
				name: 'Clinics and practices',
				risk: 'In-house tools wired to EHR and billing APIs, whose keys sit in .env.'
			},
			{ name: 'Health tech teams', risk: 'Fixtures and logs that carry patient contact details.' },
			{ name: 'Research labs', risk: 'Analysis code next to participant data and cloud credentials.' }
		]
	},
	{
		title: 'Finance and legal',
		industries: [
			{ name: 'Fintech and payments', risk: 'Stripe keys, card numbers in test data, payment webhooks.' },
			{ name: 'Accounting and tax', risk: 'Client spreadsheets with SSNs and contact details.' },
			{ name: 'Law firms', risk: 'Document automation over client names, emails and case files.' },
			{ name: 'Insurance', risk: 'Claims tooling built on policyholder records.' }
		]
	},
	{
		title: 'Software teams',
		industries: [
			{ name: 'Agencies and consultancies', risk: "Many clients' credentials across many repos." },
			{ name: 'SaaS and startups', risk: 'Production database URLs and provider keys in every service.' },
			{ name: 'Data and ML teams', risk: 'Warehouse connection strings, notebooks, AI provider keys.' },
			{ name: 'DevOps and platform', risk: 'Cloud keys, deploy tokens and logs that print secrets.' }
		]
	},
	{
		title: 'Public and independent',
		industries: [
			{ name: 'Education', risk: 'Teachers and admins scripting over student and parent records.' },
			{ name: 'Government and nonprofits', risk: 'Small teams handling citizen and donor data.' },
			{ name: 'Real estate and HR', risk: 'Tenant, applicant and employee contact lists.' },
			{ name: 'Founders and solo makers', risk: 'One laptop, every key, and no one to review the prompt.' }
		]
	}
];
