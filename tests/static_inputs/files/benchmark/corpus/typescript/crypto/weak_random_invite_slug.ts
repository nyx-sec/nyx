import { Router } from "express";
import { prisma } from "./prisma";

export const invites = Router();

// The slug is stored with the invite and handed to the client: whoever holds
// it joins the workspace.
function newSlug(): string {
  return Math.random().toString(36).slice(2, 10);
}

invites.post("/workspaces/:id/invites", async (req, res) => {
  const slug = newSlug();
  await prisma.invite.create({ data: { workspaceId: req.params.id, slug } });
  res.json({ url: `https://app.example.com/join/${slug}` });
});
