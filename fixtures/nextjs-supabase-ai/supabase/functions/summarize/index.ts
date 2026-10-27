Deno.serve(async (req: Request) => {
  const { text } = await req.json();
  return new Response(text.slice(0, 100));
});
