// validate({ body: zodSchema, query: zodSchema, params: zodSchema })
// Rejects bad input with HTTP 400 before it reaches the controller and
// replaces req.body etc. with the cleaned, typed values.
import { HttpError } from '../utils/httpError.js';

export const validate = (schemas) => (req, _res, next) => {
  for (const part of ['body', 'query', 'params']) {
    const schema = schemas[part];
    if (!schema) continue;
    const result = schema.safeParse(req[part] ?? {});
    if (!result.success) {
      const details = result.error.issues.map((i) => ({ field: i.path.join('.'), message: i.message }));
      return next(new HttpError(400, 'Validation failed', details));
    }
    // Express 5 makes req.query a getter, so store cleaned values separately.
    req.valid = { ...(req.valid || {}), [part]: result.data };
  }
  next();
};
