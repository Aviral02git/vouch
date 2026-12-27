                            
              
               
             
                
                 
 

/**
 * Optional live model path. Without a key the network runs on the deterministic
 * engine; with a key the writer step asks a real model and the answer still has
 * to pass the same five checks. Nothing about the demo depends on the model
 * being available, which is why it cannot stall a judging run.
 */
export async function callGroq(apiKey        , system        , user        )                     {
  const model = 'llama-3.1-8b-instant';
  const started = Date.now();
  try {
    const response = await fetch('https://api.groq.com/openai/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        temperature: 0,
        response_format: { type: 'json_object' },
        messages: [
          { role: 'system', content: system },
          { role: 'user', content: user },
        ],
      }),
    });
    const ms = Date.now() - started;
    if (!response.ok) {
      const detail = await response.text();
      return { ok: false, text: '', ms, model, error: `HTTP ${response.status}: ${detail.slice(0, 200)}` };
    }
    const data = (await response.json())     
                                                          
     ;
    const text = data.choices?.[0]?.message?.content ?? '';
    return { ok: text.length > 0, text, ms, model, error: text.length ? undefined : 'empty response' };
  } catch (error) {
    return {
      ok: false,
      text: '',
      ms: Date.now() - started,
      model,
      error: error instanceof Error ? error.message : 'request failed',
    };
  }
}

export const WRITER_SYSTEM =
  'You write incident reports. Reply with JSON only, no prose, using exactly these keys: ' +
  'incidentId, severity, rootCause, affectedService, firstSeen, failedCheckouts. ' +
  'severity is one of low, medium, high. Copy the facts you are given; do not invent numbers.';
