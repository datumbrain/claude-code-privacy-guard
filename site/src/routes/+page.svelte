<script lang="ts">
	import Nav from '#lib/components/Nav.svelte';
	import Hero from '#lib/components/Hero.svelte';
	import Coverage from '#lib/components/Coverage.svelte';
	import Redaction from '#lib/components/Redaction.svelte';
	import Facts from '#lib/components/Facts.svelte';
	import Detection from '#lib/components/Detection.svelte';
	import Modes from '#lib/components/Modes.svelte';
	import Config from '#lib/components/Config.svelte';
	import Install from '#lib/components/Install.svelte';
	import Footer from '#lib/components/Footer.svelte';
</script>

<svelte:head>
	<title>CCPG: Claude Code Privacy Guard</title>
	<meta name="description" content="A Claude Code plugin that blocks secrets and PII in prompts, tool calls, files and tool output before they reach the model. Local only, no telemetry.">
	<meta property="og:title" content="CCPG: Claude Code Privacy Guard">
	<meta property="og:description" content="Stops Claude Code from reading your secrets, not just from you typing them.">
	<meta property="og:type" content="website">
	<meta property="og:site_name" content="CCPG: Claude Code Privacy Guard">
	<meta property="og:locale" content="en_US">
	<meta property="og:url" content="https://datumbrain.github.io/claude-code-privacy-guard/">
	<meta property="og:image" content="https://datumbrain.github.io/claude-code-privacy-guard/assets/og.png">
	<meta property="og:image:secure_url" content="https://datumbrain.github.io/claude-code-privacy-guard/assets/og.png">
	<meta property="og:image:type" content="image/png">
	<meta property="og:image:width" content="1200">
	<meta property="og:image:height" content="630">
	<meta property="og:image:alt" content="Claude Code Privacy Guard: your agent reads more than you type.">
	<meta name="twitter:card" content="summary_large_image">
	<meta name="twitter:title" content="CCPG: Claude Code Privacy Guard">
	<meta name="twitter:description" content="Stops Claude Code from reading your secrets, not just from you typing them.">
	<meta name="twitter:image" content="https://datumbrain.github.io/claude-code-privacy-guard/assets/og.png">
	<meta name="twitter:image:alt" content="Claude Code Privacy Guard: your agent reads more than you type.">
	<link rel="canonical" href="https://datumbrain.github.io/claude-code-privacy-guard/">
</svelte:head>

<Nav />
<Hero />
<Coverage />
<Redaction />
<Facts />
<Detection />
<Modes />
<Config />
<Install />
<Footer />
