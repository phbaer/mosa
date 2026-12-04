# Optional release highlights

Add an optional, user-facing post before a release at
`frontend/public/release-highlights/<version>/post.md`, using the version
without the `v` prefix (for example
`frontend/public/release-highlights/2.4.0/post.md`). Add screenshots beside
it and reference them with relative Markdown image links:

```markdown
# A clearer review queue

The new overview puts pending reviews and requested changes in one place.

![The review queue with needs-attention summary](review-queue.webp)
```

The post is shown above the generated change list for that release, both in the
upgrade notice and in About → What's new. It is optional; when absent, the
existing generated list is shown by itself. Keep screenshots in the release
folder and use simple relative file paths. Images are included in the frontend
build and the post is included in the backend image. Do not include secrets or
customer data.
