# ZEROxYakuza — Research Blog

A native Jekyll theme for GitHub Pages. An original dark-only layout, English navigation, and Markdown articles. No Python, custom build scripts, npm, or custom deployment workflow are needed.

## Deploy using only the GitHub website

1. Create a GitHub repository: `username.github.io` for a personal site, or another repository name for a project site.
2. Upload the **contents** of this folder to the repository root, not the folder itself. Make sure `index.html`, `_config.yml`, `_layouts/`, `_includes/`, `_posts/`, and `assets/` are present.
3. Edit `_config.yml` to replace the example title, name, description, and other settings.
4. Go to **Settings → Pages → Build and deployment → Source**. Choose **Deploy from a branch**, select `main` and `/(root)`, and save.
5. Wait for the built-in Pages deployment. Your site URL appears in the Pages settings.

If your site is a repository project site rather than your main personal page, set `baseurl: "/repository-name"` in `_config.yml`. Keep it empty for a personal site such as `https://username.github.io`. Optionally set `url: "https://username.github.io"` (the site origin).

Do **not** add a `.nojekyll` file: GitHub Pages must run Jekyll to render Markdown, layouts and Liquid templates.

### Replacing the earlier Python version

Back up any articles or personal edits first. Remove the old `build.py`, `requirements.txt`, `scripts/`, `tests/`, and `.github/workflows/deploy.yml` from the repository. Remove `.nojekyll` if present. Then upload the new files, overwriting the old layouts, configuration and assets. Switch Pages to **Deploy from a branch**.

Use the new front matter format for any earlier posts: `categories:` followed by a YAML list and `published: false` for drafts. The four included posts have already been migrated; replace them with your own content when ready.

## Add your own avatar

Upload your photo to `assets/images/avatar.jpg` and edit `_config.yml`:

```yaml
avatar: /assets/images/avatar.jpg
```

The header displays the photo in a circular frame. If the avatar field is empty, the default logo is used instead.

## Publish an article

Create a file inside `_posts/` named `YYYY-MM-DD-your-title.md`, for example:

```markdown
---
title: "Understanding the Windows Loader"
description: "An introduction to how Windows maps executable images."
categories:
  - Windows Internals
tags:
  - windows
  - internals
featured: false
published: true
---

Write your article here.

## Introduction

Add Markdown text, tables, lists and fenced code blocks.
```

The post layout is assigned automatically. Jekyll updates the homepage, archive, category and tag listings, search index and feed on each build. Set `published: false` to keep a post unpublished. Only the newest featured article appears as featured.

The provided articles are sample content. Review or replace them before publishing.

## Project structure

| File or directory | Purpose |
| --- | --- |
| `index.html` | Homepage, written in HTML and Liquid |
| `_config.yml` | Site identity, avatar, links, title, and Jekyll settings |
| `_posts/` | Your Markdown articles |
| `_layouts/` | Shared page and article templates |
| `_includes/post-card.html` | Reusable article card |
| `assets/css/style.css` | Dark-only theme and responsive layout |
| `assets/js/main.js` | Search, table of contents and copy-code controls |
| `assets/images/` | Personal photos and article images |
| `archive/index.html` | Archive |
| `categories/index.html` | Categories |
| `tags/index.html` | Tags |
| `about.md` | About page |
| `search-index.json` | Build-time search index |
| `404.html` | Not-found page |

## Markdown images

For images inside posts, use Jekyll's relative URL filter so the images work in personal and project sites:

```markdown
![A process diagram]({{ '/assets/images/process.png' | relative_url }})
```

## Optional local preview

GitHub Pages performs the Jekyll build for you. The following is optional if you want to preview locally: install Ruby and Bundler, then run these commands separately from the project directory:

```bash
bundle install
bundle exec jekyll serve
```

Open the local address displayed by Jekyll (normally http://localhost:4000).

The source `index.html` uses Liquid expressions, which GitHub Pages renders during its native Jekyll build. Opening the source file directly without Jekyll is not equivalent to viewing the deployed site.
