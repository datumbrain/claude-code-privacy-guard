<script lang="ts">
	import { industryGroups } from '#lib/data/industries.ts';

	const repo = 'https://github.com/datumbrain/claude-code-privacy-guard';
	const links = [
		{ label: 'Source', href: repo },
		{ label: 'Releases', href: `${repo}/releases` },
		{ label: 'Report a false positive', href: `${repo}/issues/new?template=false_positive.yml` },
		{ label: 'Issues', href: `${repo}/issues` },
		{ label: 'npm', href: 'https://www.npmjs.com/package/claude-code-privacy-guard' }
	];
</script>

<footer>
	<div class="wrap">
		<div class="who-head">
			<h2>Who it's for</h2>
			<p>
				Anyone who points a coding agent at real data. CCPG reduces accidental leaks; it does not
				make a project compliant on its own.
			</p>
		</div>
		<div class="who">
			{#each industryGroups as group (group.title)}
				<div>
					<h3>{group.title}</h3>
					<ul>
						{#each group.industries as industry (industry.name)}
							<li><b>{industry.name}</b>{industry.risk}</li>
						{/each}
					</ul>
				</div>
			{/each}
		</div>
		<div class="base">
			<div>MIT licensed. Built by Datum Brain.</div>
			<div>
				{#each links as link (link.href)}
					<a href={link.href}>{link.label}</a>{" "}
				{/each}
			</div>
		</div>
	</div>
</footer>
