const request = require('supertest');
const { app, server } = require('../server');

describe('School management API basic tests', () => {
  let token;

  beforeAll((done) => {
    // Give the SQLite setup and admin seeding a short time to complete
    setTimeout(done, 300);
  });

  afterAll((done) => {
    server.close(done);
  });

  test('login with default admin should succeed', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ username: 'admin', password: 'admin123' });

    expect(res.statusCode).toBe(200);
    expect(res.body.token).toBeDefined();
    token = res.body.token;
  });

  test('fetch students list with auth should work', async () => {
    if (!token) {
      throw new Error('Missing auth token from login test');
    }

    const res = await request(app)
      .get('/api/students')
      .set('Authorization', `Bearer ${token}`);

    expect(res.statusCode).toBe(200);
    expect(Array.isArray(res.body)).toBe(true);
  });
});

