// Rate limit login attempts only, not game assets or application traffic.
export default async (_request,context)=>context.next();
export const config={path:"/__speck/login",onError:"fail",rateLimit:{windowLimit:8,windowSize:60,aggregateBy:["ip","domain"]}};
